#include "stream_http.h"
#include "stream_gw.h"
#include "stream_log.h"
#include "version.h"
#include "web_panel.h"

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

#define HOME_STREAM_CFG "/data/discord-ng/home_stream.cfg"

static void home_stream_load_cfg(void) {
    FILE *fp = fopen(HOME_STREAM_CFG, "r");
    if (!fp) return;
    int on = 0;
    if (fscanf(fp, "%d", &on) == 1) stream_gw_set_home_stream(on);
    fclose(fp);
}

static void home_stream_save_cfg(int on) {
    FILE *fp = fopen(HOME_STREAM_CFG, "w");
    if (!fp) return;
    fprintf(fp, "%d\n", on ? 1 : 0);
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
static const struct { uint32_t w, h, fps, bps; } G_PRESETS[] = {
    { 1280,  720, 30,  5000000 },
    { 1280,  720, 60,  8000000 },
    { 1920, 1080, 30,  8000000 },
    { 1920, 1080, 60, 10000000 },
    { 1280,  720, 30,  2500000 },
    { 2560, 1440, 60, 15000000 },
    { 3840, 2160, 60, 20000000 },
};
#define N_PRESETS ((int)(sizeof(G_PRESETS) / sizeof(G_PRESETS[0])))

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
static stream_http_logout_fn g_reload_ui_fn;

void stream_http_set_logout_handler(stream_http_logout_fn fn) { g_logout_fn = fn; }
void stream_http_set_reload_ui_handler(stream_http_logout_fn fn) { g_reload_ui_fn = fn; }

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
    } else if (strcmp(path, "/api/noop") == 0) {
        send_http(cfd, 200, "application/json", "{}", 2);
    } else if (strcmp(path, "/") == 0 || strncmp(path, "/index", 6) == 0) {
        send_http(cfd, 200, "text/html; charset=utf-8", WEB_PANEL_HTML, sizeof(WEB_PANEL_HTML) - 1);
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
            "\"live_video_kbps\":%u,\"live_fps\":%u,\"vc_bridge_ready\":%s,\"home_stream\":%s}",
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
            st.live_video_kbps, st.live_fps, st.vc_bridge_ready ? "true" : "false",
            stream_gw_get_home_stream() ? "true" : "false");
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
            if (p < 0 || p >= N_PRESETS) p = 3;
            int rc = stream_gw_request_start(G_PRESETS[p].w, G_PRESETS[p].h,
                                             G_PRESETS[p].fps, G_PRESETS[p].bps);
            slog("[http] POST /api/toggle -> start preset=%d rc=%d in_voice=%d gw=%d\n",
                 p, rc, st.in_voice, st.gw_connected);
            const char *resp = (rc == 0) ? "{\"ok\":true,\"action\":\"start\"}" : "{\"ok\":false}";
            send_http(cfd, 200, "application/json", resp, strlen(resp));
        }
    } else if (strcmp(method, "POST") == 0 && strncmp(path, "/api/home_stream?", 17) == 0) {
        int on = parse_qparam(path, "on", 0) ? 1 : 0;
        stream_gw_set_home_stream(on);
        home_stream_save_cfg(on);
        char resp[48];
        int rlen = snprintf(resp, sizeof(resp), "{\"ok\":true,\"home_stream\":%s}", on ? "true" : "false");
        send_http(cfd, 200, "application/json", resp, (size_t)rlen);
    } else if (strncmp(path, "/api/preset", 11) == 0) {
        int p = (int)parse_qparam(path, "i", 99);
        if (p == 99) p = (g_preset_idx + 1) % N_PRESETS;
        if (p >= 0 && p < N_PRESETS) g_preset_idx = p;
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
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/api/reload_shellui") == 0) {
        char msg[256] = "Reload is not available.";
        int ok = 0;
        if (!strcasestr(req, "\r\nX-DNG-Action: reload_shellui")) {
            snprintf(msg, sizeof(msg), "Missing confirmation header.");
        } else if (g_reload_ui_fn) {
            ok = (g_reload_ui_fn(msg, sizeof(msg)) == 0);
        }
        for (char *p = msg; *p; p++) if (*p == '"' || *p == '\\' || (unsigned char)*p < 0x20) *p = ' ';
        char resp[320];
        int rlen = snprintf(resp, sizeof(resp), "{\"ok\":%s,\"message\":\"%s\"}",
                            ok ? "true" : "false", msg);
        send_http(cfd, ok ? 200 : 400, "application/json", resp, (size_t)rlen);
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

/* Open the listening socket; -1 on failure (errno set). */
static int http_listen(uint16_t port) {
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
    if (!bound || listen(sfd, 8) != 0) {
        int e = errno;
        close(sfd);
        errno = e;
        return -1;
    }
    return sfd;
}

int stream_http_run(uint16_t port, volatile int *stop_flag) {
    int sfd = http_listen(port);
    if (sfd < 0) {
        slog("[http] listen on :%u failed: errno=%d\n", (unsigned)port, errno);
        return -1;
    }
    slog("[http] Go Live Web UI listening on http://0.0.0.0:%u/\n", (unsigned)port);
    home_stream_load_cfg();

    /* The PS5 can abort the listening socket when the network drops, which
     * left the web UI refusing connections until the payload was restarted.
     * Watch for that and open a new listener. */
    int accept_fails = 0;
    int idle_polls = 0;
    while (!(*stop_flag)) {
        struct pollfd pfd = { .fd = sfd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, 500);
        int err = errno;
        int broken = 0;
        if (pr < 0) {
            broken = (err != EINTR);
        } else if (pr > 0 && (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) {
            broken = 1;
        } else if (pr > 0) {
            idle_polls = 0;
            int cfd = accept(sfd, NULL, NULL);
            err = errno;
            if (cfd >= 0) {
                accept_fails = 0;
                handle_client(cfd);
            } else if (err != EINTR && err != EAGAIN && err != EWOULDBLOCK) {
                broken = (++accept_fails >= 5);
            }
        } else if (++idle_polls >= 10) {
            /* Every ~5 s with no traffic, check the socket is still listening. */
            idle_polls = 0;
            int acc = 0;
            socklen_t alen = sizeof(acc);
            if (getsockopt(sfd, SOL_SOCKET, SO_ACCEPTCONN, &acc, &alen) != 0 || !acc) {
                err = errno;
                broken = 1;
            }
        }
        if (!broken) continue;

        slog("[http] listener failed (errno=%d revents=%#x) -> reopening :%u\n",
             err, (unsigned)pfd.revents, (unsigned)port);
        close(sfd);
        while (!(*stop_flag) && (sfd = http_listen(port)) < 0) sleep(1);
        if (sfd < 0) return 0;
        accept_fails = 0;
        idle_polls = 0;
        slog("[http] Go Live Web UI listening again on :%u\n", (unsigned)port);
    }

    close(sfd);
    return 0;
}
