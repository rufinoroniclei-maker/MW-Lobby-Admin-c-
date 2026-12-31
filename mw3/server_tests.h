#pragma once
#include "server_panel.h"

namespace mw3host {
inline bool testPanel(QString* error) {
    if (!testSetup(error) || !testStatus(error)) return false;
    *error = "MW3 dedicated command validation";
    if (!allowed("status") || !allowed("map_restart") || !allowed("say Servidor MW3 em teste") ||
        allowed("map mp_fake") || allowed("map mp_alpha;quit") || allowed("say a\nquit") ||
        allowed("say a;status") || allowed("say a\r") || allowed("exec server.cfg")) return false;
    for (const auto& id : maps()) if (!allowed("map " + id)) return false;
    *error = "MW3 local console discovery";
    // Native Windows controls hosted by this process, no server or game.
    const auto module = GetModuleHandleW(nullptr);
    struct Fixture {
        HWND window = nullptr;
        ~Fixture() { if (window) DestroyWindow(window); }
    } fixture;
    auto w = fixture.window = CreateWindowExW(0,L"STATIC",L"MW3 test",WS_POPUP,0,0,320,200,
                                               nullptr,nullptr,module,nullptr);
    if (!w) return false;
    auto input = CreateWindowExW(0,L"EDIT",L"busy",WS_CHILD|WS_VISIBLE|ES_AUTOHSCROLL,0,150,300,24,
                                  w,nullptr,module,nullptr);
    auto output = CreateWindowExW(0,L"EDIT",L"Ready",WS_CHILD|WS_VISIBLE|ES_MULTILINE|ES_READONLY,
                                   0,0,300,140,w,nullptr,module,nullptr);
    const auto ctl = Controls::find(GetCurrentProcessId());
    if (!ctl.ready() || ctl.input != input || ctl.output != output || ctl.submit("status")) return false;
    *error = "MW3 console submit and read";
    QString base, data;
    if (!ctl.read(input,data) || data != "busy" || !ctl.read(output,base) || base != "Ready") return false;
    for (const auto& cmd : QStringList{"map mp_dome","map_restart","say Servidor MW3 em teste","status"}) {
        if (!SetWindowTextW(input,L"") || !ctl.submit(cmd) || !ctl.read(input,data) || data != cmd) return false;
    }
    if (!SetWindowTextW(output,L"Ready\r\n]status\r\nmap: mp_dome\r\nnum score ping name\r\n0 12 40 ^2Lua Azul\r\n")
        || !ctl.read(output,data)) return false;
    *error = "MW3 fresh roster";
    const auto s = response(base,data);
    if (!s.valid || s.map != "mp_dome" || s.names != QStringList{"Lua Azul"} ||
        response(data,data).valid || response(data,base).valid || response(data,data+"\nchat").valid) return false;
    *error = "MW3 panel state";
    ServerPanel panel(nullptr);
    panel.display(s,false);
    if (panel.players->count()!=1 || panel.players->item(0)->text()!="Lua Azul" ||
        !panel.summary->text().contains("mp_dome") || panel.level->count()!=16) return false;
    panel.expiry = -1;
    panel.tick();
    if (panel.players->count() || panel.expiry || panel.summary->text().contains("mp_dome")) return false;
    panel.display(s,true);
    if (!panel.summary->text().contains("manual")) return false;
    panel.display({},true);
    if (panel.players->count()) return false;
    *error = "MW3 session log fallback and source priority";
    QTemporaryDir tmp;
    if (!tmp.isValid() || !QDir(tmp.path()).mkdir("logs")) return false;
    panel.folder = tmp.path();
    const auto now = QDateTime::currentDateTimeUtc();
    panel.logSince = now.addSecs(-1);
    const auto seed = [&](const QString& file) {
        QSaveFile out(QDir(tmp.path()).filePath("logs/" + file));
        const QByteArray rows = "0:01 InitGame: \\sv_hostname\\Casa\\mapname\\mp_alpha\\g_gametype\\war\r\n"
                                "0:02 J;A;2;Lua\r\n0:03 J;B;3;Sol\r\n0:04 Q;A;2;Lua\r\n";
        return out.open(QIODevice::WriteOnly) && out.write(rows) == rows.size() && out.commit();
    };
    if (!seed("games_mp.log")) return false;
    panel.checkLog(QDateTime::currentDateTimeUtc());
    if (!panel.logList || panel.players->count()!=1 || panel.players->item(0)->text()!="Sol" ||
        !panel.summary->text().contains("mp_alpha")) return false;
    panel.display(s,false);
    panel.checkLog(QDateTime::currentDateTimeUtc());
    if (panel.logList || !panel.summary->text().contains("mp_dome")) return false;
    panel.clearData();
    panel.checkLog(now.addSecs(20));
    if (panel.players->count() || !seed("game_mp.log")) return false;
    panel.checkLog(QDateTime::currentDateTimeUtc());
    if (panel.players->count()) return false;
    error->clear();
    return true;
}
}
