#include "stream_http.h"
#include "stream_gw.h"
#include "stream_log.h"
#include "version.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static const char *state_str(stream_state_t s) {
    switch (s) {
        case STREAM_STATE_IDLE:       return "idle";
        case STREAM_STATE_CONNECTING: return "connecting";
        case STREAM_STATE_LIVE:       return "live";
        case STREAM_STATE_STOPPING:   return "stopping";
        case STREAM_STATE_ERROR:      return "error";
        default:                      return "unknown";
    }
}

static const char INDEX_HTML[] =
"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
"<meta name='viewport' content='width=device-width,initial-scale=1'>"
"<title>PS5 Discord Go Live</title>"
"<style>"
"*{box-sizing:border-box;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif}"
"body{margin:0;background:#1e1f22;color:#dbdee1;display:flex;justify-content:center;padding:20px}"
".card{width:100%;max-width:540px;background:#2b2d31;border-radius:12px;padding:22px;box-shadow:0 8px 24px rgba(0,0,0,.35)}"
"h1{margin:0 0 6px;font-size:20px;color:#fff;display:flex;align-items:center;gap:10px}"
".pill{font-size:12px;padding:3px 9px;border-radius:99px;font-weight:700;text-transform:uppercase}"
".p-idle{background:#4e5058;color:#dbdee1}.p-connecting{background:#f0b232;color:#111}"
".p-live{background:#da373c;color:#fff}.p-paused{background:#5865f2;color:#fff}.p-error{background:#ed4245;color:#fff}"
".sub{color:#949ba4;font-size:13px;margin-bottom:18px}"
".row{display:flex;justify-content:space-between;padding:8px 0;border-bottom:1px solid #383a40;font-size:14px}"
".row b{color:#fff}"
".grid{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin:16px 0}"
".stat{background:#1e1f22;border-radius:8px;padding:10px 12px}"
".stat .k{font-size:11px;color:#949ba4;text-transform:uppercase}.stat .v{font-size:18px;font-weight:700;color:#fff;margin-top:2px}"
"select{width:100%;padding:10px;border-radius:8px;border:1px solid #3f4147;background:#1e1f22;color:#fff;font-size:14px;margin-bottom:12px}"
".btns{display:flex;gap:10px}"
"button{flex:1;padding:12px;border:0;border-radius:8px;font-size:15px;font-weight:700;cursor:pointer}"
".b-go{background:#5865f2;color:#fff}.b-go:disabled{opacity:.45;cursor:not-allowed}"
".b-stop{background:#da373c;color:#fff}"
".b-out{flex:none;padding:8px 14px;font-size:13px;background:#4e5058;color:#fff}.b-out:hover{background:#da373c}"
".err{margin-top:12px;padding:10px;border-radius:8px;background:rgba(237,66,69,.15);color:#ff8a8d;font-size:13px;display:none}"
"</style></head><body><div class='card'>"
"<h1>PS5 Discord Go Live <span id='pill' class='pill p-idle'>IDLE</span></h1>"
"<div class='sub'>Native HW H.264 (Avcap2) + Opus + DAVE E2EE</div>"
"<div class='row'><span>Account</span><b id='user'>...</b></div>"
"<div class='row'><span>Voice Channel</span><b id='voice'>Not in voice</b></div>"
"<div class='row'><span>DAVE E2EE</span><b id='dave'>-</b></div>"
"<div class='row'><span>Viewers</span><b id='viewers'>0</b></div>"
"<div class='grid'>"
"<div class='stat'><div class='k'>Video FPS</div><div class='v' id='fps'>0</div></div>"
"<div class='stat'><div class='k'>Video Bitrate</div><div class='v' id='kbps'>0 kbps</div></div>"
"<div class='stat'><div class='k'>Frames / Keyframes</div><div class='v' id='frames'>0 / 0</div></div>"
"<div class='stat'><div class='k'>Audio Packets</div><div class='v' id='audio'>0</div></div>"
"</div>"
"<div style='margin:14px 0;padding:12px;background:#1e1f22;border-radius:8px'>"
"<div style='font-size:11px;color:#949ba4;text-transform:uppercase;margin-bottom:8px'>Join Voice Channel</div>"
"<select id='guildSel' onchange='fillChannels()'><option value=''>Loading servers...</option></select>"
"<select id='chanSel'><option value=''>Select a server first</option></select>"
"<div class='btns'>"
"<button id='btnJoin' class='b-go' onclick='joinVC()' disabled>Join Voice</button>"
"<button id='btnLeave' class='b-out' onclick='leaveVC()' style='flex:none' disabled>Leave</button>"
"</div>"
"<div id='vcHint' style='display:none;margin-top:8px;font-size:12px;color:#f0b232'>Sign out and back in of your PS5 user, then press the PS button once to enable Join/Leave here.</div>"
"</div>"
"<select id='preset'>"
"<option value='1280x720x30x5000000' selected>720p 30 fps (5 Mbps — Recommended)</option>"
"<option value='1280x720x60x8000000'>720p 60 fps (8 Mbps)</option>"
"<option value='1920x1080x30x8000000'>1080p 30 fps (8 Mbps)</option>"
"<option value='1920x1080x60x10000000'>1080p 60 fps (10 Mbps)</option>"
"</select>"
"<div class='btns'>"
"<button id='btnGo' class='b-go' onclick='startStream()'>Go Live</button>"
"<button id='btnStop' class='b-stop' onclick='stopStream()'>Stop</button>"
"</div>"
"<div class='box' style='margin-top:14px'>"
"<div class='k' style='margin-bottom:8px'>VOICE OVERLAY (PS5 SCREEN)</div>"
"<div style='display:flex;gap:10px;align-items:center;flex-wrap:wrap'>"
"<label style='display:flex;align-items:center;gap:6px;font-size:13px;cursor:pointer'><input type='checkbox' id='ovEn' checked onchange='saveOv()'> Enabled</label>"
"<label style='display:flex;align-items:center;gap:6px;font-size:13px;cursor:pointer'><input type='checkbox' id='ovSelf' checked onchange='saveOv()'> Show myself</label>"
"<label style='display:flex;align-items:center;gap:6px;font-size:13px;cursor:pointer'><input type='checkbox' id='ovChat' checked onchange='saveOv()'> Chat popups</label>"
"</div>"
"<select id='ovPos' onchange='saveOv()' style='margin-top:8px;margin-bottom:0'>"
"<option value='topRight' selected>Top Right</option>"
"<option value='topLeft'>Top Left</option>"
"<option value='bottomRight'>Bottom Right</option>"
"<option value='bottomLeft'>Bottom Left</option>"
"</select>"
"</div>"
"<div id='err' class='err'></div>"
"<div style='margin-top:16px;display:flex;justify-content:space-between;align-items:center;font-size:12px;color:#72767d'>"
"<span>ps5-discord-ng " DNG_VERSION_FULL "</span>"
"<a href='/api/log' style='color:#00a8fc;text-decoration:none'>Download discord-ng.log</a>"
"</div>"
"<div style='margin-top:14px;display:flex;justify-content:flex-end'>"
"<button class='b-out' onclick='signOut()'>Sign out of Discord</button>"
"</div>"
"</div><script>"
"async function signOut(){"
"if(!confirm('Sign out of Discord on this PS5?\\n\\nYou will be returned to the sign-in page.'))return;"
"let d={ok:false,message:'Could not reach the PS5.'};"
"try{const r=await fetch('/api/logout',{method:'POST',headers:{'X-DNG-Action':'logout'}});d=await r.json();}catch(e){}"
"if(!d.ok){alert(d.message||'Sign-out failed.');return;}"
"clearInterval(timer);const c=document.querySelector('.card');"
"c.innerHTML=\"<h1>Signed out</h1><div class='sub' id='msg'></div>\";document.getElementById('msg').textContent=d.message;"
"(function waitSetup(){setTimeout(async()=>{try{const r=await fetch('/api/qr/status');if(r.ok){location.reload();return;}}catch(e){}waitSetup();},1000);})();}"
"async function refresh(){"
"try{const r=await fetch('/api/status');const s=await r.json();"
"const p=document.getElementById('pill');const st=(s.state==='live'&&s.paused)?'paused':s.state;p.textContent=st.toUpperCase();p.className='pill p-'+st;"
"document.getElementById('user').textContent=s.gw_connected?(s.username+' ('+s.user_id+')'):'Connecting...';"
"if(s.gw_connected&&!chLoaded)loadChannels();"
"let vname=s.channel_id;for(const g of guilds){const ch=g.channels.find(c=>c.id===s.channel_id);if(ch){vname=g.name+' / '+ch.name;break;}}"
"document.getElementById('voice').textContent=s.in_voice?vname:'Not in a voice channel';"
"document.getElementById('dave').textContent=s.dave_version>0?('ACTIVE (v'+s.dave_version+')'):(s.state==='live'?'Passthrough':'-');"
"document.getElementById('viewers').textContent=s.viewer_count;"
"document.getElementById('fps').textContent=s.live_fps+' fps';"
"document.getElementById('kbps').textContent=s.live_video_kbps+' kbps';"
"document.getElementById('frames').textContent=s.video_frames+' / '+s.video_keyframes;"
"document.getElementById('audio').textContent=s.audio_packets;"
"vcReady=!!s.vc_bridge_ready;"
"document.getElementById('vcHint').style.display=vcReady?'none':'block';"
"document.getElementById('btnJoin').disabled=(!vcReady||!document.getElementById('chanSel').value);"
"document.getElementById('btnLeave').disabled=(!vcReady||!s.in_voice);"
"document.getElementById('btnGo').disabled=(!s.in_voice || s.state==='live' || s.state==='connecting');"
"document.getElementById('btnStop').disabled=(s.state!=='live' && s.state!=='connecting');"
"const e=document.getElementById('err');if(s.last_error){e.textContent=s.last_error;e.style.display='block';}else{e.style.display='none';}"
"}catch(x){}}"
"let guilds=[],chLoaded=false,vcReady=false;"
"async function loadChannels(){"
"try{const r=await fetch('/api/channels');if(!r.ok)return;const d=await r.json();guilds=d.guilds||[];"
"const gs=document.getElementById('guildSel');const cur=gs.value;gs.innerHTML='';"
"if(!guilds.length){gs.innerHTML=\"<option value=''>No voice servers found</option>\";return;}"
"for(const g of guilds){const o=document.createElement('option');o.value=g.id;o.textContent=g.name;gs.appendChild(o);}"
"if(cur&&guilds.some(g=>g.id===cur))gs.value=cur;chLoaded=true;fillChannels();}catch(e){}}"
"function fillChannels(){"
"const gid=document.getElementById('guildSel').value;const cs=document.getElementById('chanSel');cs.innerHTML='';"
"const g=guilds.find(x=>x.id===gid);if(!g||!g.channels.length){document.getElementById('btnJoin').disabled=true;return;}"
"let curCat=null,grp=null;"
"for(const c of g.channels){"
"if(c.cat){if(c.cat!==curCat){curCat=c.cat;grp=document.createElement('optgroup');grp.label=c.cat;cs.appendChild(grp);}}"
"else{curCat=null;grp=null;}"
"const o=document.createElement('option');o.value=c.id;o.textContent=c.name;(grp||cs).appendChild(o);}"
"document.getElementById('btnJoin').disabled=(!vcReady||!g||!g.channels.length);}"
"async function joinVC(){"
"const g=document.getElementById('guildSel').value,c=document.getElementById('chanSel').value;if(!c)return;"
"await fetch('/api/vc/join?guild='+encodeURIComponent(g)+'&channel='+encodeURIComponent(c),{method:'POST'});refresh();}"
"async function leaveVC(){await fetch('/api/vc/leave',{method:'POST'});refresh();}"
"async function startStream(){"
"const [w,h,f,b]=document.getElementById('preset').value.split('x');"
"await fetch('/api/start?w='+w+'&h='+h+'&fps='+f+'&bps='+b,{method:'POST'});refresh();}"
"async function stopStream(){await fetch('/api/stop',{method:'POST'});refresh();}"
"async function loadOv(){"
"try{const r=await fetch('/api/overlay');if(!r.ok)return;const o=await r.json();"
"document.getElementById('ovEn').checked=!!o.enabled;"
"document.getElementById('ovSelf').checked=!!o.show_self;"
"document.getElementById('ovChat').checked=(o.chat_toasts!==false);"
"if(o.pos)document.getElementById('ovPos').value=o.pos;}catch(e){}}"
"async function saveOv(){"
"const en=document.getElementById('ovEn').checked?1:0;"
"const sl=document.getElementById('ovSelf').checked?1:0;"
"const ch=document.getElementById('ovChat').checked?1:0;"
"const pos=document.getElementById('ovPos').value;"
"await fetch('/api/overlay?enabled='+en+'&self='+sl+'&chat='+ch+'&pos='+encodeURIComponent(pos),{method:'POST'});}"
"const timer=setInterval(refresh,1500);refresh();loadOv();"
"</script></body></html>";

static int g_ov_loaded = 0;
static int g_ov_enabled = 1;
static int g_ov_show_self = 1;
static int g_ov_chat = 1;
static char g_ov_pos[16] = "topRight";

static void ov_load_cfg(void) {
    if (g_ov_loaded) return;
    g_ov_loaded = 1;
    FILE *fp = fopen("/data/discord-ng/overlay.cfg", "r");
    if (!fp) return;
    int en = 1, sl = 1, ch = 1;
    char pos[16] = "topRight";
    int n = fscanf(fp, "%d %d %15s %d", &en, &sl, pos, &ch);
    if (n >= 2) {
        g_ov_enabled = en ? 1 : 0;
        g_ov_show_self = sl ? 1 : 0;
        if (n >= 4) g_ov_chat = ch ? 1 : 0;
        if (strcmp(pos, "topRight") == 0 || strcmp(pos, "topLeft") == 0 ||
            strcmp(pos, "bottomRight") == 0 || strcmp(pos, "bottomLeft") == 0) {
            snprintf(g_ov_pos, sizeof(g_ov_pos), "%s", pos);
        }
    }
    fclose(fp);
}

static void ov_save_cfg(void) {
    FILE *fp = fopen("/data/discord-ng/overlay.cfg", "w");
    if (!fp) return;
    fprintf(fp, "%d %d %s %d\n", g_ov_enabled, g_ov_show_self, g_ov_pos, g_ov_chat);
    fclose(fp);
}

static void send_http(int fd, int code, const char *ctype, const char *body, size_t blen) {
    char hdr[320];
    int hlen = snprintf(hdr, sizeof(hdr),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Access-Control-Allow-Origin: *\r\n"
        "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
        "Connection: close\r\n\r\n",
        code, code == 200 ? "OK" : (code == 204 ? "No Content" : "Bad Request"), ctype, blen);
    send(fd, hdr, (size_t)hlen, 0);
    if (blen > 0) send(fd, body, blen, 0);
}

static int g_preset_idx = 3; /* default: 3 = 1080p60 */
static const struct { uint32_t w, h, fps, bps; } G_PRESETS[4] = {
    { 1280,  720, 30,  5000000 },
    { 1280,  720, 60,  8000000 },
    { 1920, 1080, 30,  8000000 },
    { 1920, 1080, 60, 10000000 },
};

static uint32_t parse_qparam(const char *path, const char *key, uint32_t def) {
    char pat[32];
    snprintf(pat, sizeof(pat), "%s=", key);
    const char *p = strstr(path, pat);
    if (!p) return def;
    p += strlen(pat);
    char *end = NULL;
    uint32_t v = (uint32_t)strtoul(p, &end, 10);
    return (end != p) ? v : def;
}

static void parse_qstr(const char *path, const char *key, char *out, size_t cap) {
    out[0] = '\0';
    char pat[32];
    snprintf(pat, sizeof(pat), "%s=", key);
    const char *p = strstr(path, pat);
    if (!p) return;
    p += strlen(pat);
    size_t n = 0;
    while (*p && *p != '&' && *p != ' ' && n + 1 < cap) {
        if (*p == '%' && p[1] && p[2]) {
            char hx[3] = { p[1], p[2], 0 };
            out[n++] = (char)strtoul(hx, NULL, 16);
            p += 3;
        } else {
            out[n++] = (*p == '+') ? ' ' : *p;
            p++;
        }
    }
    out[n] = '\0';
}

static stream_http_logout_fn g_logout_fn;

void stream_http_set_logout_handler(stream_http_logout_fn fn) { g_logout_fn = fn; }

static void handle_client(int cfd) {
    char req[2048];
    struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ssize_t n = recv(cfd, req, sizeof(req) - 1, 0);
    if (n <= 0) { close(cfd); return; }
    req[n] = '\0';

    char method[16] = {0}, path[256] = {0};
    sscanf(req, "%15s %255s", method, path);

    if (strcmp(method, "OPTIONS") == 0) {
        send_http(cfd, 204, "text/plain", "", 0);
    } else if (strcmp(path, "/") == 0 || strncmp(path, "/index", 6) == 0) {
        send_http(cfd, 200, "text/html; charset=utf-8", INDEX_HTML, sizeof(INDEX_HTML) - 1);
    } else if (strcmp(path, "/api/log") == 0) {
        FILE *lf = fopen(DNG_LOG_PATH, "rb");
        if (!lf) {
            send_http(cfd, 404, "text/plain", "Log file not found.\n", 20);
        } else {
            fseek(lf, 0, SEEK_END);
            long sz = ftell(lf);
            if (sz < 0) sz = 0;
            if (sz > 2 * 1024 * 1024) { fseek(lf, sz - 2 * 1024 * 1024, SEEK_SET); sz = 2 * 1024 * 1024; }
            else fseek(lf, 0, SEEK_SET);
            char *lbuf = (char *)malloc((size_t)sz + 1);
            if (lbuf) {
                size_t got = fread(lbuf, 1, (size_t)sz, lf);
                char hdr[320];
                int hlen = snprintf(hdr, sizeof(hdr),
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: text/plain; charset=utf-8\r\n"
                    "Content-Disposition: attachment; filename=\"discord-ng.log\"\r\n"
                    "Content-Length: %zu\r\n"
                    "Access-Control-Allow-Origin: *\r\n"
                    "Connection: close\r\n\r\n", got);
                send(cfd, hdr, (size_t)hlen, 0);
                size_t sent = 0;
                while (sent < got) {
                    ssize_t w = send(cfd, lbuf + sent, got - sent, 0);
                    if (w <= 0) break;
                    sent += (size_t)w;
                }
                free(lbuf);
            }
            fclose(lf);
        }
    } else if (strcmp(path, "/api/status") == 0) {
        stream_status_t st;
        stream_gw_get_status(&st);
        char json_buf[1280];
        int jlen = snprintf(json_buf, sizeof(json_buf),
            "{\"version\":\"%s\",\"gw_connected\":%s,\"username\":\"%s\",\"user_id\":\"%s\","
            "\"guild_id\":\"%s\",\"channel_id\":\"%s\",\"in_voice\":%s,"
            "\"game_title_id\":\"%s\",\"game_title\":\"%s\","
            "\"state\":\"%s\",\"paused\":%s,\"preset\":%d,\"last_error\":\"%s\","
            "\"width\":%u,\"height\":%u,\"fps\":%u,\"bitrate\":%u,"
            "\"dave_version\":%u,\"viewer_count\":%u,"
            "\"video_frames\":%llu,\"video_keyframes\":%llu,\"video_bytes\":%llu,"
            "\"audio_packets\":%llu,\"audio_bytes\":%llu,"
            "\"live_video_kbps\":%u,\"live_fps\":%u,\"vc_bridge_ready\":%s}",
            DNG_VERSION_FULL, st.gw_connected ? "true" : "false", st.username, st.user_id,
            st.guild_id, st.channel_id, st.in_voice ? "true" : "false",
            st.game_title_id, st.game_title,
            state_str(st.state), st.paused ? "true" : "false", g_preset_idx, st.last_error,
            st.width, st.height, st.fps, st.bitrate,
            (unsigned)st.dave_version, st.viewer_count,
            (unsigned long long)st.video_frames,
            (unsigned long long)st.video_keyframes,
            (unsigned long long)st.video_bytes,
            (unsigned long long)st.audio_packets,
            (unsigned long long)st.audio_bytes,
            st.live_video_kbps, st.live_fps, st.vc_bridge_ready ? "true" : "false");
        send_http(cfd, 200, "application/json", json_buf, (size_t)jlen);
    } else if (strncmp(path, "/api/toggle", 11) == 0) {
        stream_status_t st;
        stream_gw_get_status(&st);
        if (st.state == STREAM_STATE_LIVE || st.state == STREAM_STATE_CONNECTING) {
            slog("[http] POST /api/toggle -> stop (state=%s)\n", state_str(st.state));
            stream_gw_request_stop();
            send_http(cfd, 200, "application/json", "{\"ok\":true,\"action\":\"stop\"}", 27);
        } else {
            int p = g_preset_idx;
            if (p < 0 || p > 3) p = 3;
            int rc = stream_gw_request_start(G_PRESETS[p].w, G_PRESETS[p].h,
                                             G_PRESETS[p].fps, G_PRESETS[p].bps);
            slog("[http] POST /api/toggle -> start preset=%d rc=%d in_voice=%d gw=%d\n",
                 p, rc, st.in_voice, st.gw_connected);
            const char *resp = (rc == 0) ? "{\"ok\":true,\"action\":\"start\"}" : "{\"ok\":false}";
            send_http(cfd, 200, "application/json", resp, strlen(resp));
        }
    } else if (strncmp(path, "/api/preset", 11) == 0) {
        int p = (int)parse_qparam(path, "i", 99);
        if (p == 99) p = (g_preset_idx + 1) & 3;
        if (p >= 0 && p <= 3) g_preset_idx = p;
        slog("[http] POST %s -> preset=%d\n", path, g_preset_idx);
        char resp[64];
        int rlen = snprintf(resp, sizeof(resp), "{\"ok\":true,\"preset\":%d}", g_preset_idx);
        send_http(cfd, 200, "application/json", resp, (size_t)rlen);
    } else if (strncmp(path, "/api/start", 10) == 0) {
        uint32_t w   = parse_qparam(path, "w", 1280);
        uint32_t h   = parse_qparam(path, "h", 720);
        uint32_t fps = parse_qparam(path, "fps", 30);
        uint32_t bps = parse_qparam(path, "bps", 5000000);
        int rc = stream_gw_request_start(w, h, fps, bps);
        const char *resp = (rc == 0) ? "{\"ok\":true}" : "{\"ok\":false}";
        send_http(cfd, 200, "application/json", resp, strlen(resp));
    } else if (strncmp(path, "/api/stop", 9) == 0) {
        stream_gw_request_stop();
        send_http(cfd, 200, "application/json", "{\"ok\":true}", 11);
    } else if (strcmp(path, "/api/channels") == 0) {
        char *cbuf = (char *)malloc(262144);
        if (cbuf) {
            int clen = stream_gw_get_channels_json(cbuf, 262144);
            if (clen >= 0) send_http(cfd, 200, "application/json", cbuf, (size_t)clen);
            else send_http(cfd, 500, "application/json", "{\"guilds\":[]}", 13);
            free(cbuf);
        } else {
            send_http(cfd, 500, "application/json", "{\"guilds\":[]}", 13);
        }
    } else if (strncmp(path, "/api/vc/join", 12) == 0) {
        char gid[48], cid[48];
        parse_qstr(path, "guild", gid, sizeof(gid));
        parse_qstr(path, "channel", cid, sizeof(cid));
        uint32_t seq = stream_gw_request_vc_join(gid, cid);
        char resp[64];
        int rlen = snprintf(resp, sizeof(resp), "{\"ok\":%s,\"seq\":%u}", seq ? "true" : "false", seq);
        send_http(cfd, seq ? 200 : 400, "application/json", resp, (size_t)rlen);
    } else if (strncmp(path, "/api/vc/leave", 13) == 0) {
        uint32_t seq = stream_gw_request_vc_leave();
        char resp[64];
        int rlen = snprintf(resp, sizeof(resp), "{\"ok\":true,\"seq\":%u}", seq);
        send_http(cfd, 200, "application/json", resp, (size_t)rlen);
    } else if (strcmp(path, "/api/vc_cmd") == 0) {
        char jbuf[256];
        int jlen = stream_gw_get_vc_cmd_json(jbuf, sizeof(jbuf));
        if (jlen >= 0) send_http(cfd, 200, "application/json", jbuf, (size_t)jlen);
        else send_http(cfd, 200, "application/json", "{\"seq\":0,\"action\":\"\"}", 21);
    } else if (strncmp(path, "/api/vc_cmd/ack", 15) == 0) {
        uint32_t seq = parse_qparam(path, "seq", 0);
        int ok = (int)parse_qparam(path, "ok", 1);
        char err[96];
        parse_qstr(path, "err", err, sizeof(err));
        stream_gw_ack_vc_cmd(seq, ok, err);
        send_http(cfd, 200, "application/json", "{\"ok\":true}", 11);
    } else if (strncmp(path, "/api/overlay", 12) == 0 && (path[12] == '\0' || path[12] == '?')) {
        ov_load_cfg();
        if (strcmp(method, "POST") == 0 && path[12] == '?') {
            if (strstr(path, "enabled=")) g_ov_enabled = parse_qparam(path, "enabled", 1) ? 1 : 0;
            if (strstr(path, "self="))    g_ov_show_self = parse_qparam(path, "self", 1) ? 1 : 0;
            if (strstr(path, "chat="))    g_ov_chat = parse_qparam(path, "chat", 1) ? 1 : 0;
            char pbuf[24] = {0};
            parse_qstr(path, "pos", pbuf, sizeof(pbuf));
            if (pbuf[0]) {
                if (strcmp(pbuf, "topRight") == 0 || strcmp(pbuf, "topLeft") == 0 ||
                    strcmp(pbuf, "bottomRight") == 0 || strcmp(pbuf, "bottomLeft") == 0) {
                    snprintf(g_ov_pos, sizeof(g_ov_pos), "%s", pbuf);
                }
            }
            ov_save_cfg();
        }
        stream_status_t st;
        stream_gw_get_status(&st);
        int in_game = (st.game_title_id[0] != '\0');
        int ov_sup = (access("/system_ex/rnps/apps/NPXS40297/manifest.json", F_OK) == 0);
        char msgs[2048] = "[]";
        if (g_ov_chat) stream_gw_get_chat_toasts_json(msgs, sizeof(msgs));
        char resp[2560];
        int rlen = snprintf(resp, sizeof(resp),
            "{\"supported\":%s,\"enabled\":%s,\"pos\":\"%s\",\"show_self\":%s,\"chat_toasts\":%s,"
            "\"in_game\":%s,\"idle_opacity\":0.45,\"other_idle_opacity\":0.58,\"talk_opacity\":0.95,"
            "\"stream_state\":\"%s\",\"stream_paused\":%s,\"viewer_count\":%u,\"messages\":%s}",
            ov_sup ? "true" : "false",
            g_ov_enabled ? "true" : "false", g_ov_pos,
            g_ov_show_self ? "true" : "false", g_ov_chat ? "true" : "false",
            in_game ? "true" : "false",
            state_str(st.state), st.paused ? "true" : "false", st.viewer_count, msgs);
        send_http(cfd, 200, "application/json", resp, (size_t)rlen);
    } else if (strncmp(path, "/api/diag", 9) == 0) {
        /* Read-only Game Base connectivity probe: the injected JS posts short
         * strings here (native-module keys, DiscordAccessor getter results) so
         * they land in discord-ng.log for offline analysis. No state change. */
        char d[224] = {0};
        parse_qstr(path, "d", d, sizeof(d));
        for (char *p = d; *p; p++) if ((unsigned char)*p < 0x20) *p = ' ';
        slog("[http] DIAG %s\n", d);
        send_http(cfd, 200, "application/json", "{\"ok\":true}", 11);
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/api/logout") == 0) {
        /* The custom header makes browsers preflight cross-site requests, which this
         * server never approves, so another web page can't sign the user out. */
        char msg[256] = "Sign-out is not available.", resp[400];
        int ok = 0;
        if (!strcasestr(req, "\r\nX-DNG-Action: logout")) {
            snprintf(msg, sizeof(msg), "Missing confirmation header.");
        } else if (g_logout_fn) {
            ok = (g_logout_fn(msg, sizeof(msg)) == 0);
        }
        for (char *p = msg; *p; p++) if (*p == '"' || *p == '\\' || (unsigned char)*p < 0x20) *p = ' ';
        int rlen = snprintf(resp, sizeof(resp), "{\"ok\":%s,\"message\":\"%s\"}", ok ? "true" : "false", msg);
        send_http(cfd, ok ? 200 : 400, "application/json", resp, (size_t)rlen);
    } else {
        send_http(cfd, 404, "text/plain", "Not Found", 9);
    }
    close(cfd);
}

int stream_http_run(uint16_t port, volatile int *stop_flag) {
    int sfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sfd < 0) return -1;
    int one = 1;
    setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
    setsockopt(sfd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = INADDR_ANY;

    int bound = 0;
    for (int attempt = 0; attempt < 15; attempt++) {
        if (bind(sfd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            bound = 1;
            break;
        }
        usleep(100000);
    }
    if (!bound) {
        slog("[http] bind(:%u) failed: errno=%d\n", (unsigned)port, errno);
        close(sfd);
        return -1;
    }
    if (listen(sfd, 8) != 0) {
        close(sfd);
        return -1;
    }
    slog("[http] Go Live Web UI listening on http://0.0.0.0:%u/\n", (unsigned)port);

    while (!(*stop_flag)) {
        struct pollfd pfd = { .fd = sfd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, 500);
        if (pr <= 0) continue;
        int cfd = accept(sfd, NULL, NULL);
        if (cfd >= 0) handle_client(cfd);
    }

    close(sfd);
    return 0;
}
