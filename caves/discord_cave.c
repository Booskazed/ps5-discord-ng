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
typedef void (*fn_ws_poll_t)(void *ws);
typedef void (*fn_ws_send_text_t)(void *ws, const void *std_str);
typedef const void *(*fn_json_get_t)(const void *json_val, const char *key);
typedef void (*fn_json_as_str_t)(void *std_str_out, const void *json_val);
typedef void (*fn_free_sized_t)(void *ptr, uint64_t sz);
typedef int32_t (*fn_set_active_t)(void *core, uint64_t req_id, uint32_t active);
typedef void (*fn_on_user_changed_t)(void *core, uint64_t user_id);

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
};

__attribute__((section(".ctx"), used))
volatile struct discord_ctx g_ctx;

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

__attribute__((visibility("default")))
void hook_gw_send(void *gw, const void *json_val) {
    if (gw) {
        uint64_t ws = *(const uint64_t *)((const uint8_t *)gw + 0x88);
        if (ws) g_ctx.gw_ws = ws;
    }
    g_ctx.cnt_gw_send++;
    ((fn_gw_send_t)g_ctx.orig_gw_send)(gw, json_val);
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
