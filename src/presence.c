/* Lightweight Discord Gateway v10 Rich Presence ("Playing <Game> on PlayStation 5").
 * Zero firmware-specific offsets: uses sceKernelGetAppInfo + appmeta param.json / param.sfo.
 */
#include "presence.h"
#include "libressl_dyn.h"

#include <errno.h>
#include <netdb.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/user.h>

typedef struct ps5_app_info {
    uint32_t app_id;
    uint64_t unknown1;
    uint32_t app_type;
    char     title_id[10];
    char     unknown2[0x3c];
} ps5_app_info_t;

extern int sceKernelGetAppInfo(pid_t pid, ps5_app_info_t *info);

static volatile int g_stop = 0;
static int g_started = 0;
static pthread_t g_thr;
static char g_token[256];
static uint32_t g_raw_mode = 1;

/* ---- JSON helpers ---- */
static void json_escape(const char *src, char *dst, size_t cap) {
    size_t j = 0;
    for (size_t i = 0; src[i] && j + 2 < cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            dst[j++] = '\\';
            dst[j++] = (char)c;
        } else if (c == '\n' || c == '\r' || c == '\t') {
            dst[j++] = ' ';
        } else if (c >= 0x20) {
            dst[j++] = (char)c;
        }
    }
    dst[j] = '\0';
}

static int json_get_int(const char *json, const char *key, int *out) {
    char pat[80];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return -1;
    p = strchr(p + strlen(pat), ':');
    if (!p) return -1;
    p++;
    while (*p == ' ' || *p == '\t') p++;
    *out = atoi(p);
    return 0;
}

static int json_extract_str_after(const char *p, const char *key, char *out, size_t cap) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *k = strstr(p, pat);
    if (!k) return -1;
    k = strchr(k + strlen(pat), ':');
    if (!k) return -1;
    k++;
    while (*k == ' ' || *k == '\t' || *k == '\r' || *k == '\n') k++;
    if (*k != '"') return -1;
    k++;
    size_t i = 0;
    while (*k && *k != '"' && i + 1 < cap) {
        if (*k == '\\' && k[1]) {
            k++;
            if (*k == 'n' || *k == 'r' || *k == 't') out[i++] = ' ';
            else out[i++] = *k;
        } else {
            out[i++] = *k;
        }
        k++;
    }
    out[i] = '\0';
    return (i > 0) ? 0 : -1;
}

/* ---- PS5 param.json & PS4 param.sfo title lookup ---- */
static int read_title_from_param_json(const char *path, char *out, size_t cap) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    char *buf = malloc(65536);
    if (!buf) { fclose(f); return -1; }
    size_t n = fread(buf, 1, 65535, f);
    fclose(f);
    buf[n] = '\0';

    int rc = -1;
    const char *en = strstr(buf, "\"en-US\"");
    if (en) rc = json_extract_str_after(en, "titleName", out, cap);
    if (rc != 0) rc = json_extract_str_after(buf, "titleName", out, cap);
    free(buf);
    return rc;
}

static uint16_t rd16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }

static int read_title_from_param_sfo(const char *path, char *out, size_t cap) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    uint8_t *buf = malloc(16384);
    if (!buf) { fclose(f); return -1; }
    size_t n = fread(buf, 1, 16384, f);
    fclose(f);
    if (n < 20 || memcmp(buf, "\0PSF", 4) != 0) { free(buf); return -1; }

    uint32_t key_off  = rd32(buf + 0x08);
    uint32_t data_off = rd32(buf + 0x0c);
    uint32_t count    = rd32(buf + 0x10);
    int rc = -1;
    for (uint32_t i = 0; i < count && (20 + (i + 1) * 16) <= n; i++) {
        const uint8_t *e = buf + 20 + i * 16;
        uint16_t k_rel = rd16(e + 0);
        uint32_t d_len = rd32(e + 4);
        uint32_t d_rel = rd32(e + 12);
        if (key_off + k_rel >= n || data_off + d_rel >= n) continue;
        if (strcmp((const char *)(buf + key_off + k_rel), "TITLE") == 0) {
            size_t len = d_len;
            if (data_off + d_rel + len > n) len = n - (data_off + d_rel);
            if (len >= cap) len = cap - 1;
            memcpy(out, buf + data_off + d_rel, len);
            out[len] = '\0';
            while (len > 0 && (out[len - 1] == '\0' || out[len - 1] == '\n' || out[len - 1] == '\r'))
                out[--len] = '\0';
            if (len > 0) rc = 0;
            break;
        }
    }
    free(buf);
    return rc;
}

static void lookup_game_name(const char *tid, char *name_out, size_t cap) {
    char path[256];
    snprintf(path, sizeof(path), "/system_data/priv/appmeta/%s/param.json", tid);
    if (read_title_from_param_json(path, name_out, cap) == 0) return;
    snprintf(path, sizeof(path), "/user/appmeta/%s/param.json", tid);
    if (read_title_from_param_json(path, name_out, cap) == 0) return;
    snprintf(path, sizeof(path), "/system_data/priv/appmeta/%s/param.sfo", tid);
    if (read_title_from_param_sfo(path, name_out, cap) == 0) return;
    snprintf(path, sizeof(path), "/user/appmeta/%s/param.sfo", tid);
    if (read_title_from_param_sfo(path, name_out, cap) == 0) return;
    snprintf(name_out, cap, "%s", tid);
}

/* Returns 1 if a game/app is running (fills title_id & game_name), 0 if on Home. */
static int detect_active_game(char *tid_out, size_t tid_cap, char *name_out, size_t name_cap) {
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0 };
    size_t sz = 0;
    if (sysctl(mib, 4, NULL, &sz, NULL, 0) < 0 || !sz) return 0;
    uint8_t *buf = malloc(sz);
    if (!buf) return 0;

    int found = 0;
    if (sysctl(mib, 4, buf, &sz, NULL, 0) == 0) {
        size_t off = 0;
        while (off < sz) {
            struct kinfo_proc *ki = (struct kinfo_proc *)(buf + off);
            if (ki->ki_structsize <= 0) break;
            ps5_app_info_t info;
            memset(&info, 0, sizeof(info));
            if (sceKernelGetAppInfo(ki->ki_pid, &info) == 0) {
                info.title_id[9] = '\0';
                /* Real games have 9-char Title IDs (PPSAxxxxx / CUSAxxxxx / etc.), skip NPXS system apps */
                if (strlen(info.title_id) == 9 && strncmp(info.title_id, "NPXS", 4) != 0 &&
                    (strncmp(info.title_id, "PPSA", 4) == 0 ||
                     strncmp(info.title_id, "CUSA", 4) == 0 ||
                     strncmp(info.title_id, "PPXA", 4) == 0 ||
                     strncmp(info.title_id, "CUSB", 4) == 0)) {
                    snprintf(tid_out, tid_cap, "%s", info.title_id);
                    lookup_game_name(tid_out, name_out, name_cap);
                    found = 1;
                    break;
                }
            }
            off += (size_t)ki->ki_structsize;
        }
    }
    free(buf);
    if (!found) { tid_out[0] = '\0'; name_out[0] = '\0'; }
    return found;
}

/* ---- Minimal TLS + WebSocket client (reuses libSceLibreSsl3) ---- */
struct ws_tls {
    int   fd;
    void *ctx;
    void *ssl;
};

static void ws_close(struct ws_tls *c) {
    if (c->ssl) { g_ssl.SSL_free(c->ssl); c->ssl = NULL; }
    if (c->ctx) { g_ssl.SSL_CTX_free(c->ctx); c->ctx = NULL; }
    if (c->fd >= 0) { close(c->fd); c->fd = -1; }
}

static int ws_write_all(struct ws_tls *c, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        int n = g_ssl.SSL_write(c->ssl, buf + off, (int)(len - off));
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static int ws_read_all(struct ws_tls *c, uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        int n = g_ssl.SSL_read(c->ssl, buf + off, (int)(len - off));
        if (n <= 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static int ws_send_text(struct ws_tls *c, const char *txt) {
    size_t len = strlen(txt);
    uint8_t hdr[14];
    size_t hlen = 0;
    hdr[hlen++] = 0x81;
    if (len < 126) {
        hdr[hlen++] = (uint8_t)(0x80 | len);
    } else {
        hdr[hlen++] = 0x80 | 126;
        hdr[hlen++] = (uint8_t)(len >> 8);
        hdr[hlen++] = (uint8_t)(len & 0xff);
    }
    uint8_t mask[4];
    g_ssl.RAND_bytes(mask, 4);
    memcpy(hdr + hlen, mask, 4);
    hlen += 4;
    if (ws_write_all(c, hdr, hlen) != 0) return -1;

    uint8_t *m = malloc(len ? len : 1);
    if (!m) return -1;
    for (size_t i = 0; i < len; i++) m[i] = ((uint8_t)txt[i]) ^ mask[i & 3];
    int rc = ws_write_all(c, m, len);
    free(m);
    return rc;
}

/* Read one WS frame; drains large payloads cleanly so stream stays aligned. */
static int ws_recv_frame(struct ws_tls *c, uint8_t *op_out, char *buf, size_t cap) {
    uint8_t h[2];
    int n = g_ssl.SSL_read(c->ssl, h, 2);
    if (n <= 0) return -1;
    if (n == 1 && g_ssl.SSL_read(c->ssl, h + 1, 1) <= 0) return -1;

    *op_out = h[0] & 0x0f;
    int masked = (h[1] & 0x80) != 0;
    uint64_t plen = h[1] & 0x7f;
    if (plen == 126) {
        uint8_t e[2];
        if (ws_read_all(c, e, 2) != 0) return -1;
        plen = ((uint64_t)e[0] << 8) | e[1];
    } else if (plen == 127) {
        uint8_t e[8];
        if (ws_read_all(c, e, 8) != 0) return -1;
        plen = 0;
        for (int i = 0; i < 8; i++) plen = (plen << 8) | e[i];
    }
    uint8_t mask[4] = {0};
    if (masked && ws_read_all(c, mask, 4) != 0) return -1;

    size_t kept = 0;
    uint8_t tmp[512];
    uint64_t rem = plen;
    uint64_t idx = 0;
    while (rem > 0) {
        size_t chunk = (rem > sizeof(tmp)) ? sizeof(tmp) : (size_t)rem;
        if (ws_read_all(c, tmp, chunk) != 0) return -1;
        for (size_t i = 0; i < chunk; i++, idx++) {
            uint8_t b = masked ? (tmp[i] ^ mask[idx & 3]) : tmp[i];
            if (kept + 1 < cap) buf[kept++] = (char)b;
        }
        rem -= chunk;
    }
    buf[kept] = '\0';
    return (int)kept;
}

static int ws_connect_gateway(struct ws_tls *c) {
    memset(c, 0, sizeof(*c));
    c->fd = -1;

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo("gateway.discord.gg", "443", &hints, &res) != 0 || !res) return -1;

    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) { freeaddrinfo(res); return -1; }
    struct timeval tv = { .tv_sec = 10, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
        close(fd); freeaddrinfo(res); return -1;
    }
    freeaddrinfo(res);

    void *ctx = g_ssl.SSL_CTX_new(g_ssl.TLS_client_method());
    if (!ctx) { close(fd); return -1; }
    void *ssl = g_ssl.SSL_new(ctx);
    if (!ssl) { g_ssl.SSL_CTX_free(ctx); close(fd); return -1; }
    g_ssl.SSL_ctrl(ssl, LSSL_SSL_CTRL_SET_TLSEXT_HOST, 0, (void *)"gateway.discord.gg");
    g_ssl.SSL_set_fd(ssl, fd);
    if (g_ssl.SSL_connect(ssl) != 1) {
        g_ssl.SSL_free(ssl); g_ssl.SSL_CTX_free(ctx); close(fd); return -1;
    }
    c->fd = fd; c->ctx = ctx; c->ssl = ssl;

    static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    uint8_t rk[16];
    g_ssl.RAND_bytes(rk, 16);
    char ws_key[32];
    size_t j = 0;
    for (size_t i = 0; i < 16; i += 3) {
        uint32_t v = ((uint32_t)rk[i] << 16) |
                     ((i + 1 < 16) ? ((uint32_t)rk[i + 1] << 8) : 0) |
                     ((i + 2 < 16) ? rk[i + 2] : 0);
        ws_key[j++] = b64[(v >> 18) & 63];
        ws_key[j++] = b64[(v >> 12) & 63];
        ws_key[j++] = (i + 1 < 16) ? b64[(v >> 6) & 63] : '=';
        ws_key[j++] = (i + 2 < 16) ? b64[v & 63] : '=';
    }
    ws_key[j] = '\0';

    char upg[512];
    int ulen = snprintf(upg, sizeof(upg),
        "GET /?v=10&encoding=json HTTP/1.1\r\n"
        "Host: gateway.discord.gg\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: %s\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "User-Agent: Mozilla/5.0 (PlayStation; PlayStation 5)\r\n\r\n", ws_key);
    if (ws_write_all(c, (const uint8_t *)upg, (size_t)ulen) != 0) { ws_close(c); return -1; }

    char hdr[4096];
    size_t hpos = 0;
    while (hpos + 1 < sizeof(hdr)) {
        int n = g_ssl.SSL_read(c->ssl, hdr + hpos, 1);
        if (n <= 0) { ws_close(c); return -1; }
        hdr[++hpos] = '\0';
        if (hpos >= 4 && memcmp(hdr + hpos - 4, "\r\n\r\n", 4) == 0) break;
    }
    if (!strstr(hdr, " 101 ")) { ws_close(c); return -1; }

    struct timeval rtv = { .tv_sec = 2, .tv_usec = 0 };
    setsockopt(c->fd, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));
    return 0;
}

static void send_presence_update(struct ws_tls *c, const char *game_name, int64_t start_ms) {
    char payload[512];
    if (game_name && game_name[0]) {
        char esc[192];
        json_escape(game_name, esc, sizeof(esc));
        snprintf(payload, sizeof(payload),
            "{\"op\":3,\"d\":{\"since\":null,\"activities\":[{"
            "\"name\":\"%s\",\"type\":0,\"platform\":\"ps5\","
            "\"timestamps\":{\"start\":%lld}"
            "}],\"status\":\"online\",\"afk\":false}}",
            esc, (long long)start_ms);
    } else {
        snprintf(payload, sizeof(payload),
            "{\"op\":3,\"d\":{\"since\":null,\"activities\":[],\"status\":\"online\",\"afk\":false}}");
    }
    ws_send_text(c, payload);
}

static void *presence_worker(void *arg) {
    (void)arg;
    int backoff = 5;
    char cur_tid[16] = {0};
    char cur_name[128] = {0};
    int64_t start_ms = 0;

    while (!g_stop) {
        struct ws_tls c;
        if (ws_connect_gateway(&c) != 0) {
            for (int i = 0; i < backoff && !g_stop; i++) sleep(1);
            if (backoff < 30) backoff *= 2;
            continue;
        }
        backoff = 5;

        int hb_ms = 41250;
        int seq = -1;
        int identified = 0;
        time_t last_hb = time(NULL);
        time_t last_poll = 0;
        char msg[2048];

        while (!g_stop) {
            time_t now = time(NULL);
            if (identified && (int)(now - last_hb) * 1000 >= hb_ms) {
                char hb[64];
                if (seq >= 0) snprintf(hb, sizeof(hb), "{\"op\":1,\"d\":%d}", seq);
                else snprintf(hb, sizeof(hb), "{\"op\":1,\"d\":null}");
                if (ws_send_text(&c, hb) != 0) break;
                last_hb = now;
            }
            if (identified && (now - last_poll) >= 10) {
                last_poll = now;
                char tid[16] = {0}, gname[128] = {0};
                detect_active_game(tid, sizeof(tid), gname, sizeof(gname));
                if (strcmp(tid, cur_tid) != 0) {
                    snprintf(cur_tid, sizeof(cur_tid), "%s", tid);
                    snprintf(cur_name, sizeof(cur_name), "%s", gname);
                    start_ms = (int64_t)time(NULL) * 1000LL;
                    send_presence_update(&c, cur_name, start_ms);
                }
            }

            uint8_t op = 0;
            int n = ws_recv_frame(&c, &op, msg, sizeof(msg));
            if (n < 0) {
                if (g_stop) break;
                if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
                break; /* reconnect */
            }
            if (op == 0x8) break; /* close */
            if (op != 0x1) continue;

            int jop = -1;
            int s = -1;
            if (json_get_int(msg, "s", &s) == 0 && s > 0) seq = s;
            if (json_get_int(msg, "op", &jop) != 0) continue;

            if (jop == 10 && !identified) {
                json_get_int(msg, "heartbeat_interval", &hb_ms);
                if (hb_ms < 5000) hb_ms = 41250;
                last_hb = time(NULL);

                char auth[300];
                if (g_raw_mode) snprintf(auth, sizeof(auth), "%s", g_token);
                else snprintf(auth, sizeof(auth), "Bearer %s", g_token);

                char id_msg[640];
                snprintf(id_msg, sizeof(id_msg),
                    "{\"op\":2,\"d\":{\"token\":\"%s\",\"intents\":0,"
                    "\"properties\":{\"os\":\"PlayStation 5\",\"browser\":\"PlayStation 5\",\"device\":\"PlayStation 5\"}}}",
                    auth);
                if (ws_send_text(&c, id_msg) != 0) break;
                identified = 1;
                /* Force immediate initial presence publish */
                cur_tid[0] = '\x01';
                last_poll = 0;
            } else if (jop == 1) {
                char hb[64];
                if (seq >= 0) snprintf(hb, sizeof(hb), "{\"op\":1,\"d\":%d}", seq);
                else snprintf(hb, sizeof(hb), "{\"op\":1,\"d\":null}");
                if (ws_send_text(&c, hb) != 0) break;
                last_hb = time(NULL);
            } else if (jop == 7 || jop == 9) {
                break; /* reconnect */
            }
        }
        ws_close(&c);
        for (int i = 0; i < 3 && !g_stop; i++) sleep(1);
    }
    return NULL;
}

int presence_start(const char *token, uint32_t raw_mode) {
    if (!token || !token[0] || g_started) return -1;
    snprintf(g_token, sizeof(g_token), "%s", token);
    g_raw_mode = raw_mode;
    g_stop = 0;

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 256 * 1024);
    int rc = pthread_create(&g_thr, &attr, presence_worker, NULL);
    pthread_attr_destroy(&attr);
    if (rc == 0) g_started = 1;
    return rc;
}

void presence_stop(void) {
    if (!g_started) return;
    g_stop = 1;
    pthread_join(g_thr, NULL);
    memset(g_token, 0, sizeof(g_token));
    g_started = 0;
}
