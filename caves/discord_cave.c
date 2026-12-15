/* Position-independent hook cave for SceDiscordDaemon (libdiscord.sprx, FW 13.20 & 13.60).
 *
 * Bridges Go Live main-gateway signaling (OP 18 STREAM_CREATE, OP 19 STREAM_DELETE,
 * OP 21 STREAM_PING, OP 22 STREAM_SET_PAUSED) over libdiscord.sprx's own live
 * GatewaySocket so PS5 Game Base voice chat stays connected simultaneously!
 *
 * Intercepts STREAM_CREATE (0x1175d0) and STREAM_SERVER_UPDATE (0x117bb0) to pass
 * {stream_key, rtc_server_id, rtc_channel_id, endpoint, token} back to ps5-discord-ng
 * via g_ctx, suppressing libdiscord's dormant/broken stream ActiveCall handler.
 */
#include <stdint.h>
#include <stddef.h>

typedef void (*fn_gw_send_t)(void *gw, const void *json_val);
typedef void (*fn_gw_on_msg_t)(void *gw, const void *std_str);
typedef void (*fn_ws_poll_t)(void *ws);
typedef void (*fn_ws_send_text_t)(void *ws, const void *std_str);
typedef const void *(*fn_json_get_t)(const void *json_val, const char *key);
typedef void (*fn_json_as_str_t)(void *std_str_out, const void *json_val);
typedef void (*fn_free_sized_t)(void *ptr, uint64_t sz);
typedef int32_t (*fn_set_active_t)(void *core, uint64_t req_id, uint32_t active);
typedef void (*fn_on_user_changed_t)(void *core, uint64_t user_id);
typedef int32_t (*fn_http2_add_hdr_t)(int32_t req_id, const char *name, const char *value, int32_t mode);
typedef int32_t (*fn_http2_create_req_t)(int32_t tmpl_id, const char *method, const char *url, uint64_t content_len);
typedef int32_t (*fn_http2_ws_create_t)(int32_t tmpl_id, const char *url,
                                        void *cb1, void *cb2, void *cb3, void *cb4,
                                        void *recv_buf, uint64_t recv_buf_sz,
                                        void *userdata, uint64_t flags);

/* DiscordDaemonCore fields (same on 12.40 and 13.20) */
#define CORE_SELF_USER_ID 0xe8   /* u64 own Discord user id */
#define CORE_ACTIVE       0xf0   /* u8, sent to PartyDaemon as the user's "active" flag */

/* Must match DD_CTX_* layout in stream/stream_gw.cpp and src/main.c */
struct discord_ctx {
    uint64_t magic;              /* 0x00: "DSCNGDD1" */
    uint64_t ld_base;            /* 0x08: libdiscord.sprx base */
    uint64_t orig_gw_send;       /* 0x10: trampoline to 0xbdfa0 */
    uint64_t orig_ws_poll;       /* 0x18: trampoline to 0x3f9b50 */
    uint64_t fn_ws_send_text;    /* 0x20: ld_base + 0x3f95a0 */
    uint64_t fn_json_get;        /* 0x28: ld_base + 0x3cfb20 */
    uint64_t fn_json_as_str;     /* 0x30: ld_base + 0x3cdde0 */
    uint64_t fn_free_sized;      /* 0x38: ld_base + 0xb890 */

    /* Live state written by cave, read by ps5-discord-ng */
    uint64_t gw_ws;              /* 0x40: Main Gateway WebSocket* ([gw + 0x88]) */
    uint64_t cnt_gw_send;        /* 0x48 */
    uint64_t cnt_ws_poll;        /* 0x50 */
    uint64_t cnt_cmd_sent;       /* 0x58 */
    uint32_t sc_seq;             /* 0x60: incremented on STREAM_CREATE */
    uint32_t ssu_seq;            /* 0x64: incremented on STREAM_SERVER_UPDATE */

    /* Outgoing command slot written by ps5-discord-ng, consumed by hook_ws_poll */
    uint32_t cmd_ready;          /* 0x68: 1 = pending send, 0 = idle */
    uint32_t cmd_len;            /* 0x6c: byte length of cmd_json */
    uint64_t last_poll_ws;       /* 0x70: last ws seen by hook_ws_poll */
    uint64_t last_poll_state;    /* 0x78: *(u32*)(ws + 0xe8) */

    char cmd_json[512];          /* 0x80..0x27f */

    /* Captured STREAM_CREATE fields */
    char sc_stream_key[128];     /* 0x280 */
    char sc_rtc_server_id[32];   /* 0x300 */
    char sc_rtc_channel_id[32];  /* 0x320 */

    /* Captured STREAM_SERVER_UPDATE fields */
    char ssu_stream_key[128];    /* 0x340 */
    char ssu_endpoint[128];      /* 0x3c0 */
    char ssu_token[128];         /* 0x440 */

    /* Per-firmware WebSocket::state offset (0xe8 on 13.x, 0xc8 on 12.20) */
    uint32_t ws_state_off;       /* 0x4c0 */
    uint32_t _pad;               /* 0x4c4 */
    /* SceDiscordDaemon eboot (NPXS40210): "Switching..." fix, see hook_set_active */
    uint64_t fn_set_active;      /* 0x4c8: DiscordDaemonCore::SetActive (original) */
    uint64_t fn_on_user_changed; /* 0x4d0: DiscordDaemonCore::OnUserChanged */
    uint64_t cnt_set_active;     /* 0x4d8 */
    uint64_t cnt_user_refresh;   /* 0x4e0 */
    uint32_t raw_mode;           /* 0x4e8: 1 = rewrite OP 2 IDENTIFY to web-consistent + trimmed caps */
    uint32_t cnt_ident_rewritten;/* 0x4ec */
    uint64_t orig_gw_on_msg;     /* 0x4f0: trampoline to GatewaySocket::OnMessage */
    uint32_t cnt_ready_stripped; /* 0x4f8: count of READY/READY_SUPPLEMENTAL stripped in-place */
    uint32_t last_ready_saved_kb;/* 0x4fc: KiB removed from last stripped READY */
    uint64_t fn_http2_add_hdr;   /* 0x500: real sceHttp2AddRequestHeader */
    uint64_t fn_http2_create_req;/* 0x508: real sceHttp2CreateRequestWithURL */
    uint32_t cnt_science_blocked;/* 0x510: /api/v9/science requests dropped in raw_mode */
    uint32_t cnt_http_hdr_rewritten;/* 0x514: REST headers rewritten to Chrome Web */
    uint64_t fn_http2_ws_create; /* 0x518: real sceHttp2WebSocketCreateRequest */
    uint64_t ws_big_buf;         /* 0x520: 8 MB RW recv buffer for Gateway WS READY */
    uint64_t ws_big_buf_sz;      /* 0x528: size of ws_big_buf in bytes */
    uint32_t cnt_ws_buf_bumped;  /* 0x530: Gateway WS sockets given ws_big_buf */
    uint32_t _pad2;              /* 0x534 */
};

/* Pre-formatted web identity strings past the trampolines; must match DD_*_OFF in src/main.c */
#define DD_WEB_PROPS_OFF     0x1900u
#define DD_WEB_PROPS_CAP     0x400u
#define DD_WEB_B64_PROPS_OFF 0x1D00u
#define DD_WEB_B64_PROPS_CAP 0x400u
#define DD_WEB_UA_OFF        0x2100u
#define DD_WEB_UA_CAP        0x200u

__attribute__((section(".ctx"), used))
static volatile struct discord_ctx g_ctx;

static void copy_sony_str_and_free(volatile char *dst, size_t dst_cap, uint8_t s[32]) {
    uint64_t len = *(const uint64_t *)(s + 0x10);
    uint64_t cap = *(const uint64_t *)(s + 0x18);
    const uint8_t *src = (cap >= 0x10) ? *(const uint8_t *const *)s : s;

    if (dst_cap > 0) {
        size_t n = (len < dst_cap - 1) ? (size_t)len : (dst_cap - 1);
        for (size_t i = 0; i < n; i++) dst[i] = (char)src[i];
        dst[n] = '\0';
    }

    if (cap >= 0x10 && src) {
        uint8_t *p = (uint8_t *)(uintptr_t)src;
        uint64_t sz = cap + 1;
        if (sz >= 0x1000) {
            p = *(uint8_t **)(p - 8);
            sz = cap + 0x28;
        }
        ((fn_free_sized_t)g_ctx.fn_free_sized)(p, sz);
    }
}

static void extract_json_str(const void *d, const char *key, volatile char *dst, size_t dst_cap) {
    fn_json_get_t jget = (fn_json_get_t)g_ctx.fn_json_get;
    fn_json_as_str_t jstr = (fn_json_as_str_t)g_ctx.fn_json_as_str;
    const void *v = jget(d, key);
    uint8_t tmp[32];
    for (int i = 0; i < 32; i++) tmp[i] = 0;
    jstr(tmp, v);
    copy_sony_str_and_free(dst, dst_cap, tmp);
}

__attribute__((minsize, noinline))
static int rewrite_dd_identify(void *ws, const void *json_val) {
    if (!g_ctx.raw_mode || !ws || !json_val || !g_ctx.fn_json_get || !g_ctx.fn_json_as_str || !g_ctx.fn_ws_send_text)
        return 0;
    /* Json::Value type at +0x8: 1=int, 2=uint, 7=object */
    if (((const uint8_t *)json_val)[8] != 7) return 0;
    fn_json_get_t jget = (fn_json_get_t)g_ctx.fn_json_get;
    const void *op_v = jget(json_val, "op");
    if (!op_v) return 0;
    uint8_t op_t = ((const uint8_t *)op_v)[8];
    if ((op_t != 1 && op_t != 2) || *(const int64_t *)op_v != 2) return 0;

    const void *d = jget(json_val, "d");
    if (!d || ((const uint8_t *)d)[8] != 7) return 0;

    uint32_t st_off = g_ctx.ws_state_off ? g_ctx.ws_state_off : 0xe8u;
    if (*(const uint32_t *)((const uint8_t *)ws + st_off) != 1) return 0;

    const volatile char *wp = (const volatile char *)((uintptr_t)&g_ctx + DD_WEB_PROPS_OFF);
    if (wp[0] != '{') return 0;

    volatile char tok[256];
    tok[0] = '\0';
    extract_json_str(d, "token", tok, sizeof(tok));
    if (!tok[0]) return 0;

    char buf[1280];
    uint32_t out = 0;
    const char *p1 = "{\"op\":2,\"d\":{\"token\":\"";
    /* 86079 = 0x1503F: libdiscord's 0x11030 | LAZY_USER_NOTES|NO_AFFINITIES|VERSIONED_READ_STATES|
     * VERSIONED_USER_GUILD_SETTINGS|PASSIVE_GUILD_UPDATE_V2. Drops OAuth2 intents, suppresses
     * unsubscribed guild updates, and trims READY payload size for 150+ server accounts. */
    const char *p2 = "\",\"capabilities\":86079,\"properties\":";
    const char *p3 = ",\"compress\":false,\"client_state\":{\"guild_versions\":{}}}}";
    for (uint32_t i = 0; p1[i] && out < sizeof(buf) - 1; i++) buf[out++] = p1[i];
    for (uint32_t i = 0; i < sizeof(tok) && tok[i] && out < sizeof(buf) - 1; i++) buf[out++] = tok[i];
    for (uint32_t i = 0; p2[i] && out < sizeof(buf) - 1; i++) buf[out++] = p2[i];
    for (uint32_t i = 0; i < DD_WEB_PROPS_CAP - 1 && wp[i] && out < sizeof(buf) - 1; i++) buf[out++] = wp[i];
    for (uint32_t i = 0; p3[i] && out < sizeof(buf) - 1; i++) buf[out++] = p3[i];
    buf[out] = '\0';

    uint64_t s[4];
    s[0] = (uint64_t)(uintptr_t)buf;
    s[1] = 0;
    s[2] = (uint64_t)out;
    s[3] = (uint64_t)out | 0x10ULL;
    ((fn_ws_send_text_t)g_ctx.fn_ws_send_text)(ws, s);
    g_ctx.cnt_ident_rewritten++;
    return 1;
}

__attribute__((visibility("default")))
void hook_gw_send(void *gw, const void *json_val) {
    void *ws = NULL;
    if (gw) {
        ws = (void *)(uintptr_t)(*(const uint64_t *)((const uint8_t *)gw + 0x88));
        if (ws) g_ctx.gw_ws = (uint64_t)(uintptr_t)ws;
    }
    g_ctx.cnt_gw_send++;
    if (rewrite_dd_identify(ws, json_val)) return;
    ((fn_gw_send_t)g_ctx.orig_gw_send)(gw, json_val);
}

static int mem_eq(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i]) return 0;
    }
    return 1;
}

static int contains_at_bounds(const char *buf, size_t len, const char *pat, size_t plen) {
    if (len < plen) return 0;
    size_t head = len < 256 ? len : 256;
    for (size_t i = 0; i + plen <= head; i++) {
        if (mem_eq(buf + i, pat, plen)) return 1;
    }
    if (len > 256) {
        size_t tail_start = len > 96 ? len - 96 : 0;
        for (size_t i = tail_start; i + plen <= len; i++) {
            if (mem_eq(buf + i, pat, plen)) return 1;
        }
    }
    return 0;
}

static int is_ready_dispatch(const char *buf, size_t len) {
    return contains_at_bounds(buf, len, "\"t\":\"READY\"", 11) ||
           contains_at_bounds(buf, len, "\"t\":\"READY_SUPPLEMENTAL\"", 24);
}

static int should_strip_key(const char *k, size_t n) {
    /* Only strip independent bloat fields (keep channels for StartCall() lookup,
     * users/merged_members/merged_presences for libdiscord's parallel indexing). */
    switch (n) {
        case 5:  return mem_eq(k, "roles", 5) || mem_eq(k, "notes", 5);
        case 6:  return mem_eq(k, "emojis", 6);
        case 7:  return mem_eq(k, "threads", 7);
        case 8:  return mem_eq(k, "stickers", 8);
        case 9:  return mem_eq(k, "presences", 9);
        case 10: return mem_eq(k, "read_state", 10);
        case 11: return mem_eq(k, "experiments", 11);
        case 15: return mem_eq(k, "stage_instances", 15);
        case 17: return mem_eq(k, "soundboard_sounds", 17) || mem_eq(k, "guild_experiments", 17);
        case 19: return mem_eq(k, "user_guild_settings", 19);
        case 21: return mem_eq(k, "permission_overwrites", 21);
        case 22: return mem_eq(k, "guild_scheduled_events", 22);
        default: return 0;
    }
}

static size_t skip_json_string(const char *buf, size_t len, size_t pos) {
    /* pos points at opening '"' */
    pos++;
    while (pos < len) {
        char c = buf[pos];
        if (c == '\\') {
            pos += 2;
            continue;
        }
        if (c == '"') return pos;
        pos++;
    }
    return len;
}

/* Single-pass in-place compaction (w <= r invariant): empties heavy arrays/objects in
 * READY / READY_SUPPLEMENTAL before libdiscord's jsoncpp parser allocates a DOM tree. */
__attribute__((minsize, noinline))
static size_t strip_ready_json_inplace(char *buf, size_t len) {
    size_t r = 0, w = 0;
    while (r < len) {
        if (buf[r] != '"') {
            buf[w++] = buf[r++];
            continue;
        }
        size_t q_end = skip_json_string(buf, len, r);
        if (q_end >= len) {
            while (r < len) buf[w++] = buf[r++];
            break;
        }
        size_t klen = q_end - r - 1;
        size_t next = q_end + 1;
        while (next < len && (buf[next] == ' ' || buf[next] == '\t' || buf[next] == '\r' || buf[next] == '\n'))
            next++;

        if (next < len && buf[next] == ':' && should_strip_key(buf + r + 1, klen)) {
            size_t v = next + 1;
            while (v < len && (buf[v] == ' ' || buf[v] == '\t' || buf[v] == '\r' || buf[v] == '\n'))
                v++;
            if (v < len && (buf[v] == '[' || buf[v] == '{')) {
                char open_ch = buf[v];
                char close_ch = (open_ch == '[') ? ']' : '}';
                /* Scan balanced container starting at v */
                size_t p = v + 1;
                int depth = 1;
                while (p < len && depth > 0) {
                    char c = buf[p];
                    if (c == '"') {
                        size_t se = skip_json_string(buf, len, p);
                        if (se >= len) { p = len; break; }
                        p = se + 1;
                        continue;
                    }
                    if (c == open_ch) depth++;
                    else if (c == close_ch) depth--;
                    p++;
                }
                if (depth == 0) {
                    /* Copy key + ':' + open_ch, then emit close_ch */
                    for (size_t i = r; i <= q_end; i++) buf[w++] = buf[i];
                    buf[w++] = ':';
                    buf[w++] = open_ch;
                    buf[w++] = close_ch;
                    r = p;
                    continue;
                }
            }
        }
        for (size_t i = r; i <= q_end; i++) buf[w++] = buf[i];
        r = q_end + 1;
    }
    if (w < len) buf[w] = '\0';
    return w;
}

__attribute__((visibility("default")))
void hook_gw_on_msg(void *gw, const void *std_str) {
    if (std_str) {
        const uint8_t *raw = (const uint8_t *)std_str;
        uint64_t len = *(const uint64_t *)(raw + 0x10);
        uint64_t cap = *(const uint64_t *)(raw + 0x18);
        if (cap >= 0x10 && len >= 4096) {
            char *buf = *(char *const *)raw;
            if (buf && is_ready_dispatch(buf, (size_t)len)) {
                size_t new_len = strip_ready_json_inplace(buf, (size_t)len);
                if (new_len < (size_t)len) {
                    g_ctx.cnt_ready_stripped++;
                    g_ctx.last_ready_saved_kb = (uint32_t)(((size_t)len - new_len) >> 10);
                    uint64_t s[4];
                    s[0] = (uint64_t)(uintptr_t)buf;
                    s[1] = 0;
                    s[2] = (uint64_t)new_len;
                    s[3] = (uint64_t)new_len | 0x10ULL;
                    ((fn_gw_on_msg_t)g_ctx.orig_gw_on_msg)(gw, s);
                    return;
                }
            }
        }
    }
    ((fn_gw_on_msg_t)g_ctx.orig_gw_on_msg)(gw, std_str);
}

__attribute__((visibility("default")))
void hook_ws_poll(void *ws) {
    g_ctx.cnt_ws_poll++;
    if (ws) {
        g_ctx.last_poll_ws = (uint64_t)(uintptr_t)ws;
        uint32_t st_off = g_ctx.ws_state_off ? g_ctx.ws_state_off : 0xe8u;
        uint32_t state = *(const uint32_t *)((const uint8_t *)ws + st_off);
        g_ctx.last_poll_state = (uint64_t)state;
        if ((uint64_t)(uintptr_t)ws == g_ctx.gw_ws && g_ctx.cmd_ready == 1 && state == 1) {
            uint32_t len = g_ctx.cmd_len;
            if (len > 0 && len < sizeof(g_ctx.cmd_json)) {
                /* Non-owning Sony std::string (cap >= 0x10 -> SendText reads ptr & len) */
                uint64_t s[4];
                s[0] = (uint64_t)(uintptr_t)&g_ctx.cmd_json[0];
                s[1] = 0;
                s[2] = (uint64_t)len;
                s[3] = (uint64_t)len | 0x10ULL;
                ((fn_ws_send_text_t)g_ctx.fn_ws_send_text)(ws, s);
                g_ctx.cnt_cmd_sent++;
            }
            g_ctx.cmd_ready = 0;
        }
    }
    ((fn_ws_poll_t)g_ctx.orig_ws_poll)(ws);
}

__attribute__((visibility("default")))
void hook_on_stream_create(void *gw, const void *d) {
    (void)gw;
    if (!d) return;
    extract_json_str(d, "stream_key",     g_ctx.sc_stream_key,     sizeof(g_ctx.sc_stream_key));
    extract_json_str(d, "rtc_server_id",  g_ctx.sc_rtc_server_id,  sizeof(g_ctx.sc_rtc_server_id));
    extract_json_str(d, "rtc_channel_id", g_ctx.sc_rtc_channel_id, sizeof(g_ctx.sc_rtc_channel_id));
    g_ctx.sc_seq++;
}

__attribute__((visibility("default")))
void hook_on_stream_server_update(void *gw, const void *d) {
    (void)gw;
    if (!d) return;
    extract_json_str(d, "stream_key", g_ctx.ssu_stream_key, sizeof(g_ctx.ssu_stream_key));
    extract_json_str(d, "endpoint",   g_ctx.ssu_endpoint,   sizeof(g_ctx.ssu_endpoint));
    extract_json_str(d, "token",      g_ctx.ssu_token,      sizeof(g_ctx.ssu_token));
    g_ctx.ssu_seq++;
}

/* DiscordDaemonCore::SetActive, through its vtable slot (core vtable +0x40).
 *
 * "Switching..." fix: PartyDaemon finishes a switch to Discord voice only when it
 * sees the user's active flag change in a current-user record from the daemon.
 * The daemon sets the flag itself once the call connects, and it only sends that
 * record when Discord reports a user change. If that report came before the call
 * connected, PartyDaemon still holds active=false. SetActive(true) then finds the
 * flag already set, answers OK and sends no record, so the switch waits until
 * some later user change (for example a Go Live start).
 *
 * When SetActive(true) leaves the flag set, queue the daemon's own OnUserChanged
 * for the local user. It runs on the daemon's task queue and sends the
 * current-user record, just as a user change from Discord would. */
__attribute__((visibility("default")))
int32_t hook_set_active(void *core, uint64_t req_id, uint32_t active) {
    int32_t rc = ((fn_set_active_t)g_ctx.fn_set_active)(core, req_id, active);
    g_ctx.cnt_set_active++;
    const uint8_t *c = (const uint8_t *)core;
    if (rc >= 0 && (active & 0xff) && c && c[CORE_ACTIVE] == 1 && g_ctx.fn_on_user_changed) {
        ((fn_on_user_changed_t)g_ctx.fn_on_user_changed)(core, *(const uint64_t *)(c + CORE_SELF_USER_ID));
        g_ctx.cnt_user_refresh++;
    }
    return rc;
}

static int str_ieq(const char *a, const char *b) {
    if (!a || !b) return 0;
    for (size_t i = 0; ; i++) {
        char ca = a[i], cb = b[i];
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (cb >= 'A' && cb <= 'Z') cb += 32;
        if (ca != cb) return 0;
        if (ca == '\0') return 1;
    }
}

static int str_contains(const char *s, const char *needle) {
    if (!s || !needle || !needle[0]) return 0;
    for (size_t i = 0; s[i]; i++) {
        size_t j = 0;
        while (needle[j] && s[i + j] == needle[j]) j++;
        if (!needle[j]) return 1;
    }
    return 0;
}

/* libdiscord.sprx GOT hook for sceHttp2CreateRequestWithURL: redirect /science analytics
 * telemetry to our local :8099 /api/noop endpoint in raw_mode so libdiscord gets a valid
 * reqId and 200 OK (avoiding FW 11.xx crashes on -1) while zero telemetry reaches Discord. */
__attribute__((visibility("default")))
int32_t hook_http2_create_req(int32_t tmpl_id, const char *method, const char *url, uint64_t content_len) {
    if (g_ctx.raw_mode && url && str_contains(url, "/science")) {
        g_ctx.cnt_science_blocked++;
        url = "http://127.0.0.1:8099/api/noop";
    }
    return ((fn_http2_create_req_t)g_ctx.fn_http2_create_req)(tmpl_id, method, url, content_len);
}

/* libdiscord.sprx GOT hook for sceHttp2AddRequestHeader: rewrite X-Super-Properties and
 * User-Agent to our Chrome Web identity in raw_mode so REST calls don't leak PS5 SDK headers. */
__attribute__((visibility("default")))
int32_t hook_http2_add_hdr(int32_t req_id, const char *name, const char *value, int32_t mode) {
    fn_http2_add_hdr_t orig = (fn_http2_add_hdr_t)g_ctx.fn_http2_add_hdr;
    if (g_ctx.raw_mode && name) {
        const char *web_b64 = (const char *)((uintptr_t)&g_ctx + DD_WEB_B64_PROPS_OFF);
        const char *web_ua  = (const char *)((uintptr_t)&g_ctx + DD_WEB_UA_OFF);
        if (str_ieq(name, "X-Super-Properties") && web_b64[0]) {
            int32_t rc = orig(req_id, name, web_b64, mode);
            if (web_ua[0]) orig(req_id, "User-Agent", web_ua, 0);
            orig(req_id, "Origin", "https://discord.com", 0);
            g_ctx.cnt_http_hdr_rewritten++;
            return rc;
        }
        if (str_ieq(name, "User-Agent") && web_ua[0]) {
            g_ctx.cnt_http_hdr_rewritten++;
            return orig(req_id, name, web_ua, mode);
        }
        if (str_ieq(name, "Authorization") && web_ua[0]) {
            int32_t rc = orig(req_id, name, value, mode);
            orig(req_id, "User-Agent", web_ua, 0);
            orig(req_id, "Origin", "https://discord.com", 0);
            return rc;
        }
    }
    return orig(req_id, name, value, mode);
}

/* libdiscord.sprx GOT hook for sceHttp2WebSocketCreateRequest: give the main
 * Discord Gateway WebSocket a larger receive buffer so accounts with 150-200+
 * servers don't overflow libSceHttp2's default recv buffer (0x817b1251) on READY
 * before GatewaySocket::OnMessage can strip it in-place. */
__attribute__((visibility("default")))
int32_t hook_http2_ws_create(int32_t tmpl_id, const char *url,
                             void *cb1, void *cb2, void *cb3, void *cb4,
                             void *recv_buf, uint64_t recv_buf_sz,
                             void *userdata, uint64_t flags) {
    fn_http2_ws_create_t orig = (fn_http2_ws_create_t)(uintptr_t)g_ctx.fn_http2_ws_create;
    if (!orig) return -1;
    if (g_ctx.raw_mode && g_ctx.ws_big_buf && g_ctx.ws_big_buf_sz > recv_buf_sz &&
        url && str_contains(url, "gateway.discord.gg")) {
        recv_buf    = (void *)(uintptr_t)g_ctx.ws_big_buf;
        recv_buf_sz = g_ctx.ws_big_buf_sz;
        g_ctx.cnt_ws_buf_bumped++;
    }
    return orig(tmpl_id, url, cb1, cb2, cb3, cb4, recv_buf, recv_buf_sz, userdata, flags);
}
