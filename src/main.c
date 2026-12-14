/* ps5-discord-ng standalone installer payload (FW 13.20).
 *
 * Maps real RWX code caves (via remote SYS_mmap + kernel_mprotect PROT_RWX)
 * inside SceShellUI and ScePartyDaemon while each process is safely stopped
 * with PT_ATTACH, writes the compiled caves + relocated trampolines, and
 * patches the 8 hook entry points.
 *
 * Config files on PS5:
 *   /data/discord-ng/token.txt   (ASCII token; optional "Bearer " or "raw " prefix)
 *   /data/discord-ng/mode.txt    (optional: "Bearer" or "raw"; default Bearer)
 * Outputs:
 *   /data/discord-ng/state.txt   (PIDs, module bases, cave addresses for status.py)
 *   /data/discord-ng/discord-ng.log
 */
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <machine/reg.h>
#include <ps5/kernel.h>
#include <ps5/klog.h>
#include <ps5/mdbg.h>

#include "caves_embed.h"
#include "hermes_ui.h"
#include "kmem_lock.h"
#include "libressl_dyn.h"
#include "presence.h"
#include "setup_http.h"
#include "syslog_pump.h"
#include "vault.h"
#include "discord_ident.h"
#include "stream_avcap.h"
#include "stream_gw.h"
#include "stream_http.h"
#include "stream_log.h"
#include "stream_ws.h"
#include "version.h"

static volatile int g_stream_http_stop = 0;
static volatile int g_http_running = 0;

static void *go_live_http_thread(void *arg) {
    (void)arg;
    g_http_running = 1;
    stream_http_run(SETUP_HTTP_PORT, &g_stream_http_stop);
    g_http_running = 0;
    return NULL;
}

static void probe_dns_host(const char *host) {
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    int rc = getaddrinfo(host, NULL, &hints, &res);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    long ms = (t1.tv_sec - t0.tv_sec) * 1000L + (t1.tv_nsec - t0.tv_nsec) / 1000000L;
    if (rc == 0 && res) {
        char ip[64] = "?";
        struct sockaddr_in *sin = (struct sockaddr_in *)res->ai_addr;
        inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip));
        slog("[dns] %s -> %s (%ld ms)\n", host, ip, ms);
        freeaddrinfo(res);
    } else {
        slog("[dns] %s -> FAIL rc=%d (%ld ms)\n", host, rc, ms);
    }
}

/* Log nanoDNS settings that can break voice lookups (timeout_ms, debug, bind). */
static void log_nanodns_ini(void) {
    FILE *f = fopen("/data/nanodns/nanodns.ini", "r");
    if (!f) {
        slog("[dns] nanodns.ini=absent\n");
        return;
    }
    slog("[dns] nanodns.ini=present\n");
    char line[256];
    while (fgets(line, sizeof(line), f)) {
        const char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (!strncmp(p, "timeout_ms", 10) || !strncmp(p, "debug", 5) ||
            !strncmp(p, "bind", 4)) {
            line[strcspn(line, "\r\n")] = '\0';
            slog("[dns]   %s\n", p);
        }
    }
    fclose(f);
}

static void *dns_diag_thread(void *arg) {
    (void)arg;
    log_nanodns_ini();
    probe_dns_host("gateway.discord.gg");
    probe_dns_host("discord.com");
    probe_dns_host("latency.discord.media"); /* voice-server domain (*.discord.media) */
    probe_dns_host("feature.api.playstation.com");
    return NULL;
}

#define DATA_DIR   "/data/discord-ng"
#define TOKEN_PATH "/data/discord-ng/token.txt"
#define MODE_PATH  "/data/discord-ng/mode.txt"
#define REAUTH_PATH "/data/discord-ng/reauth"
#define PID_PATH    "/data/discord-ng/pid"
#define STOP_PATH   "/data/discord-ng/stop"
#define STATE_PATH "/data/discord-ng/state.txt"
#define LOG_PATH   DNG_LOG_PATH

/* Per-firmware verified offsets & prologue bytes */
struct fw_profile {
    const char *name;
    uint32_t fw_hi; /* e.g. 0x1320 or 0x1360 */
    uint32_t csus_is_dword;

    /* Sce.Vsh.DiscordAccessor.dll.sprx */
    uint32_t da_check_avail;
    uint32_t da_get_token;
    uint32_t da_on_np_state;
    uint32_t da_get_link_st;
    uint32_t da_get_csus_st;
    uint32_t da_get_avail;
    uint32_t da_avail_flag;
    uint32_t da_is_signin;
    uint32_t da_send_text;
    uint8_t  o_geta[20];
    uint8_t  o_csus[15];

    /* libmonosgen-2.0.sprx */
    uint32_t mono_domain_get;
    uint32_t mono_string_new;
    uint32_t mono_wbarrier;

    /* ScePartyDaemon (NPXS40109/eboot.bin) */
    uint32_t pd_token_job;
    uint32_t pd_join_start;
    uint32_t pd_on_csus;
    uint32_t pd_get_userctx;
    uint32_t pd_str_assign;
    uint32_t pd_get_sec;
    uint32_t pd_canary_ptr;
    uint32_t pd_log_ring;     /* global -> {u32 counter; char slot[0x7fd][0x100]} */
    uint8_t  o_uctx[18];

    /* libdiscord.sprx */
    uint32_t ld_max_dave;
    uint32_t ld_gw_send;
    uint32_t ld_gw_on_msg;
    uint32_t ld_gw_canary_ptr;
    uint32_t ld_ws_poll;
    uint32_t ld_ws_send_text;
    uint32_t ld_on_sc;
    uint32_t ld_on_ssu;
    uint32_t ld_json_get;
    uint32_t ld_json_as_str;
    uint32_t ld_free_sized;
    uint32_t ld_ws_state_off;
    uint32_t ld_log_sink;     /* global -> SceDiscordDaemon log ring object */
    uint32_t ld_got_http2_add_hdr;
    uint32_t ld_got_http2_create_req;
    uint8_t  o_gw_send[20];

    /* SceDiscordDaemon (NPXS40210/eboot.bin), "Switching..." fix. 0 = not mapped
     * for this FW, so the fix is skipped. */
    uint32_t dd_set_active_slot;  /* DiscordDaemonCore vtable +0x40 (SetActive) */
    uint32_t dd_set_active;       /* DiscordDaemonCore::SetActive */
    uint32_t dd_on_user_changed;  /* DiscordDaemonCore::OnUserChanged */
};

static const struct fw_profile FW_PROFILES[] = {
    {
        /* Every offset matches 11.20; all target functions instruction-identical. */
        .name = "11.00", .fw_hi = 0x1100, .csus_is_dword = 0,
        .da_check_avail = 0x7410u,  .da_get_token   = 0xAB40u,
        .da_on_np_state = 0xF7B0u,  .da_get_link_st = 0xFD50u,
        .da_get_csus_st = 0x101E0u, .da_get_avail   = 0x12940u,
        .da_avail_flag  = 0x118C13u,.da_is_signin   = 0x15A80u,
        .da_send_text   = 0x55EC0u,
        .o_geta = {0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x80,0x3d,0xc5,0x62,0x10,0x00,0x00,0x49,0x89,0xf6,0x48,0x89,0xfb},
        .o_csus = {0x55,0x48,0x89,0xe5,0x48,0x83,0xec,0x40,0x80,0x3d,0x10,0x8a,0x10,0x00,0x00},
        .mono_domain_get = 0x462C0u, .mono_string_new = 0x1EF30u, .mono_wbarrier = 0xCFD0u,
        .pd_token_job   = 0x20C770u, .pd_join_start  = 0x20FF40u, .pd_on_csus    = 0x2102B0u,
        .pd_get_userctx = 0x213CB0u, .pd_str_assign  = 0x1F10u,   .pd_get_sec    = 0x208610u,
        .pd_canary_ptr  = 0xB44B78u, .pd_log_ring = 0xB4D0C8u,
        .o_uctx = {0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x48,0x83,0xec,0x20,0x4c,0x8b,0x35,0xb6,0x0e,0x93,0x00},
        .ld_max_dave      = 0x11A76Eu,
        .ld_gw_send       = 0x101A40u, .ld_gw_on_msg = 0xFE4B0u, .ld_gw_canary_ptr = 0x8C1330u,
        .ld_ws_poll       = 0x161CB0u, .ld_ws_send_text  = 0x1616D0u,
        .ld_on_sc         = 0x14E850u, .ld_on_ssu        = 0x14EE20u,
        .ld_json_get      = 0x3449C0u, .ld_json_as_str   = 0x342C40u,
        .ld_free_sized    = 0xC780u,   .ld_ws_state_off  = 0xE8u,
        .ld_log_sink      = 0x8C41A0u,
        .ld_got_http2_add_hdr = 0x8C1990u, .ld_got_http2_create_req = 0x8C1CC0u,
        .o_gw_send = {0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x53,0x48,0x83,0xec,0x28,0x4c,0x8b,0x3d,0xdc,0xf8,0x7b,0x00},
        .dd_set_active_slot = 0x58DA0u, .dd_set_active = 0x11B50u, .dd_on_user_changed = 0x14FB0u,
    },
    {
        .name = "11.20", .fw_hi = 0x1120, .csus_is_dword = 0,
        .da_check_avail = 0x7410u,  .da_get_token   = 0xAB40u,
        .da_on_np_state = 0xF7B0u,  .da_get_link_st = 0xFD50u,
        .da_get_csus_st = 0x101E0u, .da_get_avail   = 0x12940u,
        .da_avail_flag  = 0x118C13u,.da_is_signin   = 0x15A80u,
        .da_send_text   = 0x55EC0u,
        .o_geta = {0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x80,0x3d,0xc5,0x62,0x10,0x00,0x00,0x49,0x89,0xf6,0x48,0x89,0xfb},
        .o_csus = {0x55,0x48,0x89,0xe5,0x48,0x83,0xec,0x40,0x80,0x3d,0x10,0x8a,0x10,0x00,0x00},
        .mono_domain_get = 0x462C0u, .mono_string_new = 0x1EF30u, .mono_wbarrier = 0xCFD0u,
        .pd_token_job   = 0x20C770u, .pd_join_start  = 0x20FF40u, .pd_on_csus    = 0x2102B0u,
        .pd_get_userctx = 0x213CB0u, .pd_str_assign  = 0x1F10u,   .pd_get_sec    = 0x208610u,
        .pd_canary_ptr  = 0xB44B78u, .pd_log_ring = 0xB4D0C8u,
        .o_uctx = {0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x48,0x83,0xec,0x20,0x4c,0x8b,0x35,0xb6,0x0e,0x93,0x00},
        .ld_max_dave      = 0x11A76Eu,
        .ld_gw_send       = 0x101A40u, .ld_gw_on_msg = 0xFE4B0u, .ld_gw_canary_ptr = 0x8C1330u,
        .ld_ws_poll       = 0x161CB0u, .ld_ws_send_text  = 0x1616D0u,
        .ld_on_sc         = 0x14E850u, .ld_on_ssu        = 0x14EE20u,
        .ld_json_get      = 0x3449C0u, .ld_json_as_str   = 0x342C40u,
        .ld_free_sized    = 0xC780u,   .ld_ws_state_off  = 0xE8u,
        .ld_log_sink      = 0x8C41A0u,
        .ld_got_http2_add_hdr = 0x8C1990u, .ld_got_http2_create_req = 0x8C1CC0u,
        .o_gw_send = {0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x53,0x48,0x83,0xec,0x28,0x4c,0x8b,0x3d,0xdc,0xf8,0x7b,0x00},
        /* SceDiscordDaemon: same vtable slot, SetActive and OnUserChanged as 11.60. */
        .dd_set_active_slot = 0x58DA0u, .dd_set_active = 0x11B50u, .dd_on_user_changed = 0x14FB0u,
    },
    {
        /* Every offset matches 11.60; all target functions instruction-identical. */
        .name = "11.40", .fw_hi = 0x1140, .csus_is_dword = 0,
        .da_check_avail = 0x7410u,  .da_get_token   = 0xAB40u,
        .da_on_np_state = 0xF7B0u,  .da_get_link_st = 0xFD50u,
        .da_get_csus_st = 0x101E0u, .da_get_avail   = 0x12940u,
        .da_avail_flag  = 0x118C13u,.da_is_signin   = 0x15A80u,
        .da_send_text   = 0x55EC0u,
        .o_geta = {0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x80,0x3d,0xc5,0x62,0x10,0x00,0x00,0x49,0x89,0xf6,0x48,0x89,0xfb},
        .o_csus = {0x55,0x48,0x89,0xe5,0x48,0x83,0xec,0x40,0x80,0x3d,0x10,0x8a,0x10,0x00,0x00},
        .mono_domain_get = 0x462C0u, .mono_string_new = 0x1EF30u, .mono_wbarrier = 0xCFD0u,
        .pd_token_job   = 0x2129D0u, .pd_join_start  = 0x2161A0u, .pd_on_csus    = 0x216510u,
        .pd_get_userctx = 0x21A0C0u, .pd_str_assign  = 0x1F10u,   .pd_get_sec    = 0x20E870u,
        .pd_canary_ptr  = 0xB48CC8u, .pd_log_ring = 0xB510C8u,
        .o_uctx = {0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x48,0x83,0xec,0x20,0x4c,0x8b,0x35,0xf6,0xeb,0x92,0x00},
        .ld_max_dave      = 0x11A76Eu,
        .ld_gw_send       = 0x101A40u, .ld_gw_on_msg = 0xFE4B0u, .ld_gw_canary_ptr = 0x8C1330u,
        .ld_ws_poll       = 0x161CB0u, .ld_ws_send_text  = 0x1616D0u,
        .ld_on_sc         = 0x14E850u, .ld_on_ssu        = 0x14EE20u,
        .ld_json_get      = 0x3449C0u, .ld_json_as_str   = 0x342C40u,
        .ld_free_sized    = 0xC780u,   .ld_ws_state_off  = 0xE8u,
        .ld_log_sink      = 0x8C41A0u,
        .ld_got_http2_add_hdr = 0x8C1990u, .ld_got_http2_create_req = 0x8C1CC0u,
        .o_gw_send = {0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x53,0x48,0x83,0xec,0x28,0x4c,0x8b,0x3d,0xdc,0xf8,0x7b,0x00},
        /* SceDiscordDaemon matches 12.40 apart from small code shifts: same vtable slot,
         * SetActive and OnUserChanged instruction-identical. */
        .dd_set_active_slot = 0x58DA0u, .dd_set_active = 0x11B50u, .dd_on_user_changed = 0x14FB0u,
    },
    {
        /* 11.20 offsets except ScePartyDaemon */
        .name = "11.60", .fw_hi = 0x1160, .csus_is_dword = 0,
        .da_check_avail = 0x7410u,  .da_get_token   = 0xAB40u,
        .da_on_np_state = 0xF7B0u,  .da_get_link_st = 0xFD50u,
        .da_get_csus_st = 0x101E0u, .da_get_avail   = 0x12940u,
        .da_avail_flag  = 0x118C13u,.da_is_signin   = 0x15A80u,
        .da_send_text   = 0x55EC0u,
        .o_geta = {0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x80,0x3d,0xc5,0x62,0x10,0x00,0x00,0x49,0x89,0xf6,0x48,0x89,0xfb},
        .o_csus = {0x55,0x48,0x89,0xe5,0x48,0x83,0xec,0x40,0x80,0x3d,0x10,0x8a,0x10,0x00,0x00},
        .mono_domain_get = 0x462C0u, .mono_string_new = 0x1EF30u, .mono_wbarrier = 0xCFD0u,
        .pd_token_job   = 0x2129D0u, .pd_join_start  = 0x2161A0u, .pd_on_csus    = 0x216510u,
        .pd_get_userctx = 0x21A0C0u, .pd_str_assign  = 0x1F10u,   .pd_get_sec    = 0x20E870u,
        .pd_canary_ptr  = 0xB48CC8u, .pd_log_ring = 0xB510C8u,
        .o_uctx = {0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x48,0x83,0xec,0x20,0x4c,0x8b,0x35,0xf6,0xeb,0x92,0x00},
        .ld_max_dave      = 0x11A76Eu,
        .ld_gw_send       = 0x101A40u, .ld_gw_on_msg = 0xFE4B0u, .ld_gw_canary_ptr = 0x8C1330u,
        .ld_ws_poll       = 0x161CB0u, .ld_ws_send_text  = 0x1616D0u,
        .ld_on_sc         = 0x14E850u, .ld_on_ssu        = 0x14EE20u,
        .ld_json_get      = 0x3449C0u, .ld_json_as_str   = 0x342C40u,
        .ld_free_sized    = 0xC780u,   .ld_ws_state_off  = 0xE8u,
        .ld_log_sink      = 0x8C41A0u,
        .ld_got_http2_add_hdr = 0x8C1990u, .ld_got_http2_create_req = 0x8C1CC0u,
        .o_gw_send = {0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x53,0x48,0x83,0xec,0x28,0x4c,0x8b,0x3d,0xdc,0xf8,0x7b,0x00},
        /* SceDiscordDaemon matches 12.40 apart from small code shifts: same vtable slot,
         * SetActive and OnUserChanged instruction-identical. */
        .dd_set_active_slot = 0x58DA0u, .dd_set_active = 0x11B50u, .dd_on_user_changed = 0x14FB0u,
    },
    {
        .name = "12.00", .fw_hi = 0x1200, .csus_is_dword = 0,
        .da_check_avail = 0x7410u,  .da_get_token   = 0xAB40u,
        .da_on_np_state = 0xF7B0u,  .da_get_link_st = 0xFD50u,
        .da_get_csus_st = 0x101E0u, .da_get_avail   = 0x12940u,
        .da_avail_flag  = 0x118C13u,.da_is_signin   = 0x15A80u,
        .da_send_text   = 0x55F00u,
        .o_geta = {0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x80,0x3d,0xc5,0x62,0x10,0x00,0x00,0x49,0x89,0xf6,0x48,0x89,0xfb},
        .o_csus = {0x55,0x48,0x89,0xe5,0x48,0x83,0xec,0x40,0x80,0x3d,0x10,0x8a,0x10,0x00,0x00},
        .mono_domain_get = 0x46040u, .mono_string_new = 0x1EDC0u, .mono_wbarrier = 0xCE60u,
        .pd_token_job   = 0x217140u, .pd_join_start  = 0x21A920u, .pd_on_csus    = 0x21AC90u,
        .pd_get_userctx = 0x21E890u, .pd_str_assign  = 0x2150u,   .pd_get_sec    = 0x212FA0u,
        .pd_canary_ptr  = 0xB5CE98u, .pd_log_ring = 0xB64F28u,
        .o_uctx = {0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x48,0x83,0xec,0x20,0x4c,0x8b,0x35,0xf6,0xe5,0x93,0x00},
        .ld_max_dave      = 0xC3A2Du,
        .ld_gw_send       = 0xAC4B0u,  .ld_gw_on_msg = 0xA8330u, .ld_gw_canary_ptr = 0x95E278u,
        .ld_ws_poll       = 0x3AD670u, .ld_ws_send_text  = 0x3AD0A0u,
        .ld_on_sc         = 0xFD000u,  .ld_on_ssu        = 0xFD5D0u,
        .ld_json_get      = 0x388190u, .ld_json_as_str   = 0x386440u,
        .ld_free_sized    = 0xE440u,   .ld_ws_state_off  = 0xC8u,
        .ld_log_sink      = 0x9601A0u,
        .ld_got_http2_add_hdr = 0x95EE18u, .ld_got_http2_create_req = 0x95EB58u,
        .o_gw_send = {0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x53,0x48,0x83,0xec,0x48,0x4c,0x8b,0x3d,0xb4,0x1d,0x8b,0x00},
    },
    {
        /* 12.00 offsets; SceDiscordDaemon uses the 12.40 offsets. */
        .name = "12.02", .fw_hi = 0x1202, .csus_is_dword = 0,
        .da_check_avail = 0x7410u,  .da_get_token   = 0xAB40u,
        .da_on_np_state = 0xF7B0u,  .da_get_link_st = 0xFD50u,
        .da_get_csus_st = 0x101E0u, .da_get_avail   = 0x12940u,
        .da_avail_flag  = 0x118C13u,.da_is_signin   = 0x15A80u,
        .da_send_text   = 0x55F00u,
        .o_geta = {0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x80,0x3d,0xc5,0x62,0x10,0x00,0x00,0x49,0x89,0xf6,0x48,0x89,0xfb},
        .o_csus = {0x55,0x48,0x89,0xe5,0x48,0x83,0xec,0x40,0x80,0x3d,0x10,0x8a,0x10,0x00,0x00},
        .mono_domain_get = 0x46040u, .mono_string_new = 0x1EDC0u, .mono_wbarrier = 0xCE60u,
        .pd_token_job   = 0x217140u, .pd_join_start  = 0x21A920u, .pd_on_csus    = 0x21AC90u,
        .pd_get_userctx = 0x21E890u, .pd_str_assign  = 0x2150u,   .pd_get_sec    = 0x212FA0u,
        .pd_canary_ptr  = 0xB5CE98u, .pd_log_ring = 0xB64F28u,
        .o_uctx = {0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x48,0x83,0xec,0x20,0x4c,0x8b,0x35,0xf6,0xe5,0x93,0x00},
        .ld_max_dave      = 0xC3A2Du,
        .ld_gw_send       = 0xAC4B0u,  .ld_gw_on_msg = 0xA8330u, .ld_gw_canary_ptr = 0x95E278u,
        .ld_ws_poll       = 0x3AD670u, .ld_ws_send_text  = 0x3AD0A0u,
        .ld_on_sc         = 0xFD000u,  .ld_on_ssu        = 0xFD5D0u,
        .ld_json_get      = 0x388190u, .ld_json_as_str   = 0x386440u,
        .ld_free_sized    = 0xE440u,   .ld_ws_state_off  = 0xC8u,
        .ld_log_sink      = 0x9601A0u,
        .ld_got_http2_add_hdr = 0x95EE18u, .ld_got_http2_create_req = 0x95EB58u,
        .o_gw_send = {0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x53,0x48,0x83,0xec,0x48,0x4c,0x8b,0x3d,0xb4,0x1d,0x8b,0x00},
        .dd_set_active_slot = 0x58DA0u, .dd_set_active = 0x11BE0u, .dd_on_user_changed = 0x15070u,
    },
    {
        .name = "12.20", .fw_hi = 0x1220, .csus_is_dword = 0,
        .da_check_avail = 0x7410u,  .da_get_token   = 0xAB40u,
        .da_on_np_state = 0xF7B0u,  .da_get_link_st = 0xFD50u,
        .da_get_csus_st = 0x101E0u, .da_get_avail   = 0x12940u,
        .da_avail_flag  = 0x118C13u,.da_is_signin   = 0x15A80u,
        .da_send_text   = 0x55F00u,
        .o_geta = {0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x80,0x3d,0xc5,0x62,0x10,0x00,0x00,0x49,0x89,0xf6,0x48,0x89,0xfb},
        .o_csus = {0x55,0x48,0x89,0xe5,0x48,0x83,0xec,0x40,0x80,0x3d,0x10,0x8a,0x10,0x00,0x00},
        .mono_domain_get = 0x46040u, .mono_string_new = 0x1EDC0u, .mono_wbarrier = 0xCE60u,
        .pd_token_job   = 0x217140u, .pd_join_start  = 0x21A920u, .pd_on_csus    = 0x21AC90u,
        .pd_get_userctx = 0x21E890u, .pd_str_assign  = 0x2150u,   .pd_get_sec    = 0x212FA0u,
        .pd_canary_ptr  = 0xB5CE98u, .pd_log_ring = 0xB64F28u,
        .o_uctx = {0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x48,0x83,0xec,0x20,0x4c,0x8b,0x35,0xf6,0xe5,0x93,0x00},
        .ld_max_dave      = 0xC3A2Du,
        .ld_gw_send       = 0xAC4B0u,  .ld_gw_on_msg = 0xA8330u, .ld_gw_canary_ptr = 0x95E278u,
        .ld_ws_poll       = 0x3AD670u, .ld_ws_send_text  = 0x3AD0A0u,
        .ld_on_sc         = 0xFD000u,  .ld_on_ssu        = 0xFD5D0u,
        .ld_json_get      = 0x388190u, .ld_json_as_str   = 0x386440u,
        .ld_free_sized    = 0xE440u,   .ld_ws_state_off  = 0xC8u,
        .ld_log_sink      = 0x9601A0u,
        .ld_got_http2_add_hdr = 0x95EE18u, .ld_got_http2_create_req = 0x95EB58u,
        .o_gw_send = {0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x53,0x48,0x83,0xec,0x48,0x4c,0x8b,0x3d,0xb4,0x1d,0x8b,0x00},
    },
    {
        .name = "12.40", .fw_hi = 0x1240, .csus_is_dword = 0,
        .da_check_avail = 0x7410u,  .da_get_token   = 0xAB40u,
        .da_on_np_state = 0xF7B0u,  .da_get_link_st = 0xFD50u,
        .da_get_csus_st = 0x101E0u, .da_get_avail   = 0x12940u,
        .da_avail_flag  = 0x118C13u,.da_is_signin   = 0x15A80u,
        .da_send_text   = 0x55F00u,
        .o_geta = {0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x80,0x3d,0xc5,0x62,0x10,0x00,0x00,0x49,0x89,0xf6,0x48,0x89,0xfb},
        .o_csus = {0x55,0x48,0x89,0xe5,0x48,0x83,0xec,0x40,0x80,0x3d,0x10,0x8a,0x10,0x00,0x00},
        .mono_domain_get = 0x46040u, .mono_string_new = 0x1EDC0u, .mono_wbarrier = 0xCE60u,
        .pd_token_job   = 0x217650u, .pd_join_start  = 0x21AE30u, .pd_on_csus    = 0x21B1A0u,
        .pd_get_userctx = 0x21EDA0u, .pd_str_assign  = 0x2230u,   .pd_get_sec    = 0x2134B0u,
        .pd_canary_ptr  = 0xB5CEA8u, .pd_log_ring = 0xB64F28u,
        .o_uctx = {0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x48,0x83,0xec,0x20,0x4c,0x8b,0x35,0xf6,0xe0,0x93,0x00},
        .ld_max_dave      = 0xC3A2Du,
        .ld_gw_send       = 0xAC4B0u,  .ld_gw_on_msg = 0xA8330u, .ld_gw_canary_ptr = 0x95E278u,
        .ld_ws_poll       = 0x3AD670u, .ld_ws_send_text  = 0x3AD0A0u,
        .ld_on_sc         = 0xFD000u,  .ld_on_ssu        = 0xFD5D0u,
        .ld_json_get      = 0x388190u, .ld_json_as_str   = 0x386440u,
        .ld_free_sized    = 0xE440u,   .ld_ws_state_off  = 0xC8u,
        .ld_log_sink      = 0x9601A0u,
        .ld_got_http2_add_hdr = 0x95EE18u, .ld_got_http2_create_req = 0x95EB58u,
        .o_gw_send = {0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x53,0x48,0x83,0xec,0x48,0x4c,0x8b,0x3d,0xb4,0x1d,0x8b,0x00},
        .dd_set_active_slot = 0x58DA0u, .dd_set_active = 0x11BE0u, .dd_on_user_changed = 0x15070u,
    },
    {
        .name = "12.60", .fw_hi = 0x1260, .csus_is_dword = 0,
        .da_check_avail = 0x7410u,  .da_get_token   = 0xAB40u,
        .da_on_np_state = 0xF7B0u,  .da_get_link_st = 0xFD50u,
        .da_get_csus_st = 0x101E0u, .da_get_avail   = 0x12940u,
        .da_avail_flag  = 0x118C13u,.da_is_signin   = 0x15A80u,
        .da_send_text   = 0x55F00u,
        .o_geta = {0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x80,0x3d,0xc5,0x62,0x10,0x00,0x00,0x49,0x89,0xf6,0x48,0x89,0xfb},
        .o_csus = {0x55,0x48,0x89,0xe5,0x48,0x83,0xec,0x40,0x80,0x3d,0x10,0x8a,0x10,0x00,0x00},
        .mono_domain_get = 0x46040u, .mono_string_new = 0x1EDC0u, .mono_wbarrier = 0xCE60u,
        .pd_token_job   = 0x217650u, .pd_join_start  = 0x21AE30u, .pd_on_csus    = 0x21B1A0u,
        .pd_get_userctx = 0x21EDA0u, .pd_str_assign  = 0x2230u,   .pd_get_sec    = 0x2134B0u,
        .pd_canary_ptr  = 0xB5CEA8u, .pd_log_ring = 0xB64F28u,
        .o_uctx = {0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x48,0x83,0xec,0x20,0x4c,0x8b,0x35,0xf6,0xe0,0x93,0x00},
        .ld_max_dave      = 0xC3A2Du,
        .ld_gw_send       = 0xAC4B0u,  .ld_gw_on_msg = 0xA8330u, .ld_gw_canary_ptr = 0x95E278u,
        .ld_ws_poll       = 0x3AD670u, .ld_ws_send_text  = 0x3AD0A0u,
        .ld_on_sc         = 0xFD000u,  .ld_on_ssu        = 0xFD5D0u,
        .ld_json_get      = 0x388190u, .ld_json_as_str   = 0x386440u,
        .ld_free_sized    = 0xE440u,   .ld_ws_state_off  = 0xC8u,
        .ld_log_sink      = 0x9601A0u,
        .ld_got_http2_add_hdr = 0x95EE18u, .ld_got_http2_create_req = 0x95EB58u,
        .o_gw_send = {0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x53,0x48,0x83,0xec,0x48,0x4c,0x8b,0x3d,0xb4,0x1d,0x8b,0x00},
        .dd_set_active_slot = 0x58DA0u, .dd_set_active = 0x11BE0u, .dd_on_user_changed = 0x15070u,
    },
    {
        .name = "12.70", .fw_hi = 0x1270, .csus_is_dword = 0,
        .da_check_avail = 0x7410u,  .da_get_token   = 0xAB40u,
        .da_on_np_state = 0xF7B0u,  .da_get_link_st = 0xFD50u,
        .da_get_csus_st = 0x101E0u, .da_get_avail   = 0x12940u,
        .da_avail_flag  = 0x118C13u,.da_is_signin   = 0x15A80u,
        .da_send_text   = 0x55F00u,
        .o_geta = {0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x80,0x3d,0xc5,0x62,0x10,0x00,0x00,0x49,0x89,0xf6,0x48,0x89,0xfb},
        .o_csus = {0x55,0x48,0x89,0xe5,0x48,0x83,0xec,0x40,0x80,0x3d,0x10,0x8a,0x10,0x00,0x00},
        .mono_domain_get = 0x46040u, .mono_string_new = 0x1EDC0u, .mono_wbarrier = 0xCE60u,
        .pd_token_job   = 0x217650u, .pd_join_start  = 0x21AE30u, .pd_on_csus    = 0x21B1A0u,
        .pd_get_userctx = 0x21EDA0u, .pd_str_assign  = 0x2230u,   .pd_get_sec    = 0x2134B0u,
        .pd_canary_ptr  = 0xB5CEA8u, .pd_log_ring = 0xB64F28u,
        .o_uctx = {0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x48,0x83,0xec,0x20,0x4c,0x8b,0x35,0xf6,0xe0,0x93,0x00},
        .ld_max_dave      = 0xC3A2Du,
        .ld_gw_send       = 0xAC4B0u,  .ld_gw_on_msg = 0xA8330u, .ld_gw_canary_ptr = 0x95E278u,
        .ld_ws_poll       = 0x3AD670u, .ld_ws_send_text  = 0x3AD0A0u,
        .ld_on_sc         = 0xFD000u,  .ld_on_ssu        = 0xFD5D0u,
        .ld_json_get      = 0x388190u, .ld_json_as_str   = 0x386440u,
        .ld_free_sized    = 0xE440u,   .ld_ws_state_off  = 0xC8u,
        .ld_log_sink      = 0x9601A0u,
        .ld_got_http2_add_hdr = 0x95EE18u, .ld_got_http2_create_req = 0x95EB58u,
        .o_gw_send = {0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x53,0x48,0x83,0xec,0x48,0x4c,0x8b,0x3d,0xb4,0x1d,0x8b,0x00},
        .dd_set_active_slot = 0x58DA0u, .dd_set_active = 0x11BE0u, .dd_on_user_changed = 0x15070u,
    },
    {
        .name = "13.00", .fw_hi = 0x1300, .csus_is_dword = 0,
        .da_check_avail = 0x7410u,  .da_get_token   = 0xAB40u,
        .da_on_np_state = 0xF7B0u,  .da_get_link_st = 0xFD50u,
        .da_get_csus_st = 0x101E0u, .da_get_avail   = 0x12940u,
        .da_avail_flag  = 0x118C13u,.da_is_signin   = 0x15A80u,
        .da_send_text   = 0x55F00u,
        .o_geta = {0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x80,0x3d,0xc5,0x62,0x10,0x00,0x00,0x49,0x89,0xf6,0x48,0x89,0xfb},
        .o_csus = {0x55,0x48,0x89,0xe5,0x48,0x83,0xec,0x40,0x80,0x3d,0x10,0x8a,0x10,0x00,0x00},
        .mono_domain_get = 0x46520u, .mono_string_new = 0x1F000u, .mono_wbarrier = 0xCED0u,
        .pd_token_job   = 0x212BD0u, .pd_join_start  = 0x2163B0u, .pd_on_csus    = 0x216710u,
        .pd_get_userctx = 0x21A0B0u, .pd_str_assign  = 0x2220u,   .pd_get_sec    = 0x20EA30u,
        .pd_canary_ptr  = 0xB62798u, .pd_log_ring = 0xB6CEE8u,
        .o_uctx = {0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x48,0x83,0xec,0x20,0x4c,0x8b,0x35,0xd6,0x86,0x94,0x00},
        .ld_max_dave      = 0xD6997u,
        .ld_gw_send       = 0xBDFA0u,  .ld_gw_on_msg = 0xB9A90u, .ld_gw_canary_ptr = 0x9BBBA8u,
        .ld_ws_poll       = 0x3F9B50u, .ld_ws_send_text  = 0x3F95A0u,
        .ld_on_sc         = 0x1175D0u, .ld_on_ssu        = 0x117BB0u,
        .ld_json_get      = 0x3CFB20u, .ld_json_as_str   = 0x3CDDE0u,
        .ld_free_sized    = 0xB890u,   .ld_ws_state_off  = 0xE8u,
        .ld_log_sink      = 0x9C01C0u,
        .ld_got_http2_add_hdr = 0x9BC750u, .ld_got_http2_create_req = 0x9BC488u,
        .o_gw_send = {0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x53,0x48,0x83,0xec,0x48,0x4c,0x8b,0x3d,0xf4,0xdb,0x8f,0x00},
    },
    {
        .name = "13.20", .fw_hi = 0x1320, .csus_is_dword = 0,
        .da_check_avail = 0x7410u,  .da_get_token   = 0xAB40u,
        .da_on_np_state = 0xF7B0u,  .da_get_link_st = 0xFD50u,
        .da_get_csus_st = 0x101E0u, .da_get_avail   = 0x12940u,
        .da_avail_flag  = 0x118C13u,.da_is_signin   = 0x15A80u,
        .da_send_text   = 0x55F00u,
        .o_geta = {0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x80,0x3d,0xc5,0x62,0x10,0x00,0x00,0x49,0x89,0xf6,0x48,0x89,0xfb},
        .o_csus = {0x55,0x48,0x89,0xe5,0x48,0x83,0xec,0x40,0x80,0x3d,0x10,0x8a,0x10,0x00,0x00},
        .mono_domain_get = 0x46520u, .mono_string_new = 0x1F000u, .mono_wbarrier = 0xCED0u,
        .pd_token_job   = 0x212BD0u, .pd_join_start  = 0x2163B0u, .pd_on_csus    = 0x216710u,
        .pd_get_userctx = 0x21A0B0u, .pd_str_assign  = 0x2220u,   .pd_get_sec    = 0x20EA30u,
        .pd_canary_ptr  = 0xB62798u, .pd_log_ring = 0xB6CEE8u,
        .o_uctx = {0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x48,0x83,0xec,0x20,0x4c,0x8b,0x35,0xd6,0x86,0x94,0x00},
        .ld_max_dave      = 0xD6997u,
        .ld_gw_send       = 0xBDFA0u,  .ld_gw_on_msg = 0xB9A90u, .ld_gw_canary_ptr = 0x9BBBA8u,
        .ld_ws_poll       = 0x3F9B50u, .ld_ws_send_text  = 0x3F95A0u,
        .ld_on_sc         = 0x1175D0u, .ld_on_ssu        = 0x117BB0u,
        .ld_json_get      = 0x3CFB20u, .ld_json_as_str   = 0x3CDDE0u,
        .ld_free_sized    = 0xB890u,   .ld_ws_state_off  = 0xE8u,
        .ld_log_sink      = 0x9C01C0u,
        .ld_got_http2_add_hdr = 0x9BC750u, .ld_got_http2_create_req = 0x9BC488u,
        .o_gw_send = {0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x53,0x48,0x83,0xec,0x48,0x4c,0x8b,0x3d,0xf4,0xdb,0x8f,0x00},
        .dd_set_active_slot = 0x3CDA0u, .dd_set_active = 0xA6E0u,  .dd_on_user_changed = 0xCA80u,
    },
    {
        .name = "13.40", .fw_hi = 0x1340, .csus_is_dword = 1,
        .da_check_avail = 0x7660u,  .da_get_token   = 0xADD0u,
        .da_on_np_state = 0xFA40u,  .da_get_link_st = 0xFFE0u,
        .da_get_csus_st = 0x10470u, .da_get_avail   = 0x12C10u,
        .da_avail_flag  = 0x118C19u,.da_is_signin   = 0x15DE0u,
        .da_send_text   = 0x56B50u,
        .o_geta = {0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x80,0x3d,0xfb,0x5f,0x10,0x00,0x00,0x49,0x89,0xf6,0x48,0x89,0xfb},
        .o_csus = {0x55,0x48,0x89,0xe5,0x48,0x83,0xec,0x40,0x80,0x3d,0x85,0x87,0x10,0x00,0x00},
        .mono_domain_get = 0x46520u, .mono_string_new = 0x1F000u, .mono_wbarrier = 0xCED0u,
        .pd_token_job   = 0x212F20u, .pd_join_start  = 0x216720u, .pd_on_csus    = 0x216A80u,
        .pd_get_userctx = 0x21A3A0u, .pd_str_assign  = 0x2220u,   .pd_get_sec    = 0x20EBB0u,
        .pd_canary_ptr  = 0xB62798u, .pd_log_ring = 0xB6CEE8u,
        .o_uctx = {0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x48,0x83,0xec,0x20,0x4c,0x8b,0x35,0xe6,0x83,0x94,0x00},
        .ld_max_dave      = 0xD6997u,
        .ld_gw_send       = 0xBDFA0u,  .ld_gw_on_msg = 0xB9A90u, .ld_gw_canary_ptr = 0x9BBBA8u,
        .ld_ws_poll       = 0x3F9B50u, .ld_ws_send_text  = 0x3F95A0u,
        .ld_on_sc         = 0x1175D0u, .ld_on_ssu        = 0x117BB0u,
        .ld_json_get      = 0x3CFB20u, .ld_json_as_str   = 0x3CDDE0u,
        .ld_free_sized    = 0xB890u,   .ld_ws_state_off  = 0xE8u,
        .ld_log_sink      = 0x9C01C0u,
        .ld_got_http2_add_hdr = 0x9BC750u, .ld_got_http2_create_req = 0x9BC488u,
        .o_gw_send = {0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x53,0x48,0x83,0xec,0x48,0x4c,0x8b,0x3d,0xf4,0xdb,0x8f,0x00},
    },
    {
        .name = "13.42", .fw_hi = 0x1342, .csus_is_dword = 1,
        .da_check_avail = 0x7660u,  .da_get_token   = 0xADD0u,
        .da_on_np_state = 0xFA40u,  .da_get_link_st = 0xFFE0u,
        .da_get_csus_st = 0x10470u, .da_get_avail   = 0x12C10u,
        .da_avail_flag  = 0x118C19u,.da_is_signin   = 0x15DE0u,
        .da_send_text   = 0x56B50u,
        .o_geta = {0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x80,0x3d,0xfb,0x5f,0x10,0x00,0x00,0x49,0x89,0xf6,0x48,0x89,0xfb},
        .o_csus = {0x55,0x48,0x89,0xe5,0x48,0x83,0xec,0x40,0x80,0x3d,0x85,0x87,0x10,0x00,0x00},
        .mono_domain_get = 0x46520u, .mono_string_new = 0x1F000u, .mono_wbarrier = 0xCED0u,
        .pd_token_job   = 0x212F20u, .pd_join_start  = 0x216720u, .pd_on_csus    = 0x216A80u,
        .pd_get_userctx = 0x21A3A0u, .pd_str_assign  = 0x2220u,   .pd_get_sec    = 0x20EBB0u,
        .pd_canary_ptr  = 0xB62798u, .pd_log_ring = 0xB6CEE8u,
        .o_uctx = {0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x48,0x83,0xec,0x20,0x4c,0x8b,0x35,0xe6,0x83,0x94,0x00},
        .ld_max_dave      = 0xD6997u,
        .ld_gw_send       = 0xBDFA0u,  .ld_gw_on_msg = 0xB9A90u, .ld_gw_canary_ptr = 0x9BBBA8u,
        .ld_ws_poll       = 0x3F9B50u, .ld_ws_send_text  = 0x3F95A0u,
        .ld_on_sc         = 0x1175D0u, .ld_on_ssu        = 0x117BB0u,
        .ld_json_get      = 0x3CFB20u, .ld_json_as_str   = 0x3CDDE0u,
        .ld_free_sized    = 0xB890u,   .ld_ws_state_off  = 0xE8u,
        .ld_log_sink      = 0x9C01C0u,
        .ld_got_http2_add_hdr = 0x9BC750u, .ld_got_http2_create_req = 0x9BC488u,
        .o_gw_send = {0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x53,0x48,0x83,0xec,0x48,0x4c,0x8b,0x3d,0xf4,0xdb,0x8f,0x00},
        /* SceDiscordDaemon matches 13.20 apart from its version strings and build ID. */
        .dd_set_active_slot = 0x3CDA0u, .dd_set_active = 0xA6E0u,  .dd_on_user_changed = 0xCA80u,
    },
    {
        .name = "13.60", .fw_hi = 0x1360, .csus_is_dword = 1,
        .da_check_avail = 0x7660u,  .da_get_token   = 0xADD0u,
        .da_on_np_state = 0xFA40u,  .da_get_link_st = 0xFFE0u,
        .da_get_csus_st = 0x10470u, .da_get_avail   = 0x12C10u,
        .da_avail_flag  = 0x118C19u,.da_is_signin   = 0x15DE0u,
        .da_send_text   = 0x56B50u,
        .o_geta = {0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x80,0x3d,0xfb,0x5f,0x10,0x00,0x00,0x49,0x89,0xf6,0x48,0x89,0xfb},
        .o_csus = {0x55,0x48,0x89,0xe5,0x48,0x83,0xec,0x40,0x80,0x3d,0x85,0x87,0x10,0x00,0x00},
        .mono_domain_get = 0x46520u, .mono_string_new = 0x1F000u, .mono_wbarrier = 0xCED0u,
        .pd_token_job   = 0x212F20u, .pd_join_start  = 0x216720u, .pd_on_csus    = 0x216A80u,
        .pd_get_userctx = 0x21A3A0u, .pd_str_assign  = 0x2220u,   .pd_get_sec    = 0x20EBB0u,
        .pd_canary_ptr  = 0xB62798u, .pd_log_ring = 0xB6CEE8u,
        .o_uctx = {0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x48,0x83,0xec,0x20,0x4c,0x8b,0x35,0xe6,0x83,0x94,0x00},
        .ld_max_dave      = 0xD6997u,
        .ld_gw_send       = 0xBDFA0u,  .ld_gw_on_msg = 0xB9A90u, .ld_gw_canary_ptr = 0x9BBBA8u,
        .ld_ws_poll       = 0x3F9B50u, .ld_ws_send_text  = 0x3F95A0u,
        .ld_on_sc         = 0x1175D0u, .ld_on_ssu        = 0x117BB0u,
        .ld_json_get      = 0x3CFB20u, .ld_json_as_str   = 0x3CDDE0u,
        .ld_free_sized    = 0xB890u,   .ld_ws_state_off  = 0xE8u,
        .ld_log_sink      = 0x9C01C0u,
        .ld_got_http2_add_hdr = 0x9BC750u, .ld_got_http2_create_req = 0x9BC488u,
        .o_gw_send = {0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x53,0x48,0x83,0xec,0x48,0x4c,0x8b,0x3d,0xf4,0xdb,0x8f,0x00},
        /* SceDiscordDaemon matches 13.20 apart from its version strings and build ID. */
        .dd_set_active_slot = 0x3CDA0u, .dd_set_active = 0xA6E0u,  .dd_on_user_changed = 0xCA80u,
    },
};

static const struct fw_profile *select_fw_profile(void) {
    uint32_t raw = kernel_get_fw_version();
    uint32_t hi = (raw >> 16) & 0xffffu;
    for (size_t i = 0; i < sizeof(FW_PROFILES) / sizeof(FW_PROFILES[0]); i++) {
        if (FW_PROFILES[i].fw_hi == hi) return &FW_PROFILES[i];
    }
    return NULL;
}

#define SH_CAVE_SIZE 0x2000u
#define PD_CAVE_SIZE 0x1000u
#define DD_CAVE_SIZE 0x3000u
#define TRAMP_GET_AVAIL_OFF 0x0C00u
#define TRAMP_SEND_TEXT_OFF 0x0C40u
#define TRAMP_USERCTX_OFF   0x0C00u
#define TRAMP_DD_GWSEND_OFF 0x1800u
#define TRAMP_DD_WSPOLL_OFF 0x1840u
#define TRAMP_DD_ONMSG_OFF  0x1880u
#define SH_WEB_PROPS_OFF     0x1000u
#define SH_WEB_PROPS_CAP     0x0400u
#define DD_WEB_PROPS_OFF     0x1900u
#define DD_WEB_PROPS_CAP     0x0400u
#define DD_WEB_B64_PROPS_OFF 0x1D00u
#define DD_WEB_B64_PROPS_CAP 0x0400u
#define DD_WEB_UA_OFF        0x2100u
#define DD_WEB_UA_CAP        0x0200u

static void dlog(const char *fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    int len = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (len >= (int)sizeof(buf)) buf[sizeof(buf) - 2] = '\n'; /* keep the line break when cut */
    char safe[512];
    log_redact(buf, safe, sizeof(safe));   /* klog is readable by any debugger client */
    klog_printf("[discord-ng] %s", safe);
    slog("[discord-ng] %s", buf);
}

static void put64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }
static void put32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }

/* ---- Process & ptrace helpers (proven pattern from ps5-wh-widgets/remote.c) ---- */
#define KP_PID_OFF 72
static int scan_needle(const uint8_t *p, int size, const char *n, size_t nl) {
    for (int i = 0; i + (int)nl + 1 <= size; i++)
        if (p[i] == n[0] && !memcmp(p + i, n, nl) && p[i + nl] == '\0') return i;
    return -1;
}

static pid_t find_pid(const char *comm) {
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0};
    pid_t me = getpid(), found = -1;
    size_t sz = 0, nl = strlen(comm);
    if (sysctl(mib, 4, NULL, &sz, NULL, 0)) return -1;
    uint8_t *buf = malloc(sz);
    if (!buf) return -1;
    if (sysctl(mib, 4, buf, &sz, NULL, 0)) { free(buf); return -1; }
    for (uint8_t *p = buf; p < buf + sz; ) {
        int ss = *(int *)p;
        if (ss <= 0 || p + ss > buf + sz) break;
        pid_t pid = *(pid_t *)(p + KP_PID_OFF);
        if (scan_needle(p, ss, comm, nl) >= 0 && pid != me) found = pid;
        p += ss;
    }
    free(buf);
    return found;
}

static int sys_ptrace(int req, pid_t pid, caddr_t addr, int data) {
    uint8_t pc[16];
    memset(pc, 0xff, sizeof(pc));
    pid_t me = getpid();
    uint8_t caps[16];
    int ret = -1;
    /* Whole sequence under the lock: another thread's mdbg_copyout() does the same
     * save/raise/restore and would otherwise save our raised authid as "original". */
    kmem_lock();
    uint64_t authid = kernel_get_ucred_authid(me);
    if (authid && !kernel_get_ucred_caps(me, caps)) {
        if (!kernel_set_ucred_authid(me, 0x4800000000010003L) && !kernel_set_ucred_caps(me, pc))
            ret = (int)__syscall(SYS_ptrace, req, pid, addr, data);
        kernel_set_ucred_authid(me, authid);
        kernel_set_ucred_caps(me, caps);
    }
    kmem_unlock();
    return ret;
}

static int ptg(pid_t pid, struct reg *r) { return sys_ptrace(PT_GETREGS, pid, (caddr_t)r, 0); }
static int pts(pid_t pid, struct reg *r) { return sys_ptrace(PT_SETREGS, pid, (caddr_t)r, 0); }
static int remote_read(pid_t pid, uintptr_t a, void *o, size_t l) { return mdbg_copyout(pid, (intptr_t)a, o, l); }
static int remote_write_d(pid_t pid, uintptr_t a, const void *s, size_t l) {
    struct ptrace_io_desc iod = {0};
    iod.piod_op = PIOD_WRITE_D;
    iod.piod_offs = (void *)a;
    iod.piod_addr = (void *)s;
    iod.piod_len = l;
    return sys_ptrace(PT_IO, pid, (caddr_t)&iod, 0);
}

static pthread_mutex_t g_ptrace_mtx = PTHREAD_MUTEX_INITIALIZER;

/* Thread-safe brief attach + PT_IO write + detach for stream bridge commands */
int ps5_bridge_write(pid_t pid, uintptr_t addr, const void *buf, size_t len) {
    pthread_mutex_lock(&g_ptrace_mtx);
    int rc = -1;
    for (int attempt = 0; attempt < 5; attempt++) {
        if (sys_ptrace(PT_ATTACH, pid, 0, 0) != 0) {
            usleep(25000);
            continue;
        }
        if (waitpid(pid, 0, 0) == -1) {
            sys_ptrace(PT_DETACH, pid, 0, 0);
            usleep(25000);
            continue;
        }
        rc = remote_write_d(pid, addr, buf, len);
        sys_ptrace(PT_DETACH, pid, 0, 0);
        if (rc == 0) break;
        usleep(25000);
    }
    pthread_mutex_unlock(&g_ptrace_mtx);
    return rc;
}

/* Write to a live (detached) process without PT_ATTACH (never attach while the cave spins).
 * Kernel-side write: mdbg_copyin returns EPERM on retail FW 13.20 even with the debugger
 * authid, so the Hermes cave never saw replies or skip hashes. */
static int remote_write_live(pid_t pid, uintptr_t a, const void *s, size_t l) {
    /* One call per page: the SDK fallback clamps its last piece to the total length
     * rather than the remainder, so a multi-page unaligned write could run past the
     * end. It also needs the target page resident (see hermes_ui prefault). */
    const uint8_t *src = (const uint8_t *)s;
    while (l) {
        size_t n = 0x1000u - (a & 0xfffu);
        if (n > l) n = l;
        if (kernel_proc_copyin(pid, src, (intptr_t)a, n) != 0) return -1;
        a += n; src += n; l -= n;
    }
    return 0;
}

static uintptr_t gadget_of(pid_t pid) {
    intptr_t a = kernel_dynlib_resolve(pid, 0x1, "HoLVWNanBBc");
    if (!a) a = kernel_dynlib_resolve(pid, 0x2001, "HoLVWNanBBc");
    return a ? (uintptr_t)a + 0xa : 0;
}

static int remote_syscall(pid_t pid, uintptr_t g, uint64_t sn,
                          uint64_t a0, uint64_t a1, uint64_t a2,
                          uint64_t a3, uint64_t a4, uint64_t a5, uint64_t *ret) {
    struct reg bak, jmp;
    if (ptg(pid, &bak)) return -1;
    jmp = bak;
    jmp.r_rax = (int64_t)sn;
    jmp.r_rdi = a0; jmp.r_rsi = a1; jmp.r_rdx = a2;
    jmp.r_r10 = a3; jmp.r_r8  = a4; jmp.r_r9  = a5;
    jmp.r_rip = (int64_t)g;
    if (pts(pid, &jmp)) return -1;
    int rc = -1;
    for (int i = 0; i < 1000; i++) {
        if (sys_ptrace(PT_STEP, pid, (caddr_t)1, 0)) break;
        if (waitpid(pid, 0, 0) == -1) break;
        if (ptg(pid, &jmp)) break;
        if ((uint64_t)jmp.r_rsp > (uint64_t)bak.r_rsp) {
            *ret = (uint64_t)jmp.r_rax;
            rc = 0;
            break;
        }
    }
    if (pts(pid, &bak)) rc = -1;
    return rc;
}

static uintptr_t remote_mmap_rwx(pid_t pid, uintptr_t g, size_t len) {
    uint64_t ret = 0;
    int src = remote_syscall(pid, g, 477 /* SYS_mmap */, 0, len,
                             PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS,
                             (uint64_t)-1, 0, &ret);
    if (src || ret == (uint64_t)MAP_FAILED || !ret) {
        dlog("remote_mmap(%zu) failed rc=%d ret=%#lx\n", len, src, (unsigned long)ret);
        return 0;
    }
    int mr = kernel_mprotect(pid, (intptr_t)ret, len, PROT_READ | PROT_WRITE | PROT_EXEC);
    if (mr) {
        dlog("kernel_mprotect RWX @%#lx failed rc=%d\n", (unsigned long)ret, mr);
        return 0;
    }
    return (uintptr_t)ret;
}

static void make_abs_jmp14(uint8_t *dst, uint64_t target, size_t total_len) {
    dst[0] = 0xff; dst[1] = 0x25;
    dst[2] = 0x00; dst[3] = 0x00; dst[4] = 0x00; dst[5] = 0x00;
    put64(dst + 6, target);
    for (size_t i = 14; i < total_len; i++) dst[i] = 0x90;
}

/* Is cur an earlier copy's hook, i.e. a jmp into a cave of ours? Caves are page
 * mappings that start with a "DSCNG" magic. */
static int is_our_hook(pid_t pid, const uint8_t *cur, uint64_t *old_target) {
    static const uint8_t jmp_abs[6] = {0xff, 0x25, 0x00, 0x00, 0x00, 0x00};
    if (memcmp(cur, jmp_abs, sizeof(jmp_abs)) != 0) return 0;
    memcpy(old_target, cur + 6, 8);
    uint8_t magic[5];
    return remote_read(pid, (uintptr_t)(*old_target & ~(uint64_t)0x3fff), magic, sizeof(magic)) == 0 &&
           memcmp(magic, "DSCNG", sizeof(magic)) == 0;
}

/* Hooks addr with a jmp to target. A hook left by an earlier copy is moved to
 * target too: its cave holds that copy's sign-in, which may since have been
 * revoked or replaced. */
static int patch_fn(pid_t pid, uintptr_t addr, const uint8_t *expected, size_t len, uint64_t target, const char *name) {
    uint8_t cur[32];
    if (remote_read(pid, addr, cur, len)) {
        dlog("FAIL read %s @%#lx\n", name, (unsigned long)addr);
        return -1;
    }
    uint64_t old_target = 0;
    if (memcmp(cur, expected, len) != 0) {
        if (!is_our_hook(pid, cur, &old_target)) {
            dlog("SKIP/MISMATCH %s @%#lx (hooked by something else or wrong FW)\n", name, (unsigned long)addr);
            return -2;
        }
        if (old_target == target) return 0;
    }
    uint8_t jmp[32];
    make_abs_jmp14(jmp, target, len);
    uintptr_t page = addr & ~(uintptr_t)0x3fff;
    size_t mlen = ((addr & 0x3fff) + len > 0x4000) ? 0x8000 : 0x4000;
    int mr = kernel_mprotect(pid, (intptr_t)page, mlen, PROT_READ | PROT_WRITE | PROT_EXEC);
    if (mr) {
        dlog("FAIL mprotect %s @%#lx rc=%d\n", name, (unsigned long)page, mr);
        return -1;
    }
    int wr = remote_write_d(pid, addr, jmp, len);
    kernel_mprotect(pid, (intptr_t)page, mlen, PROT_READ | PROT_EXEC);
    if (wr) {
        dlog("FAIL write %s @%#lx\n", name, (unsigned long)addr);
        return -1;
    }
    if (old_target)
        dlog("re-hooked %s @%#lx -> %#lx (was %#lx)\n", name, (unsigned long)addr, (unsigned long)target,
             (unsigned long)old_target);
    else
        dlog("hooked %s @%#lx -> %#lx\n", name, (unsigned long)addr, (unsigned long)target);
    return 0;
}

/* "Switching..." fix (see hook_set_active in caves/discord_cave.c). Checks that
 * the DiscordDaemonCore vtable slot still points at SetActive and fills the cave
 * ctx in img. Returns the slot address to patch once the cave is written, or 0. */
static uintptr_t dd_prepare_set_active(pid_t dd_pid, const struct fw_profile *fw, uint8_t *img) {
    if (!fw->dd_set_active_slot) return 0;
    uintptr_t base = kernel_dynlib_mapbase_addr(dd_pid, 0);
    if (!base) return 0;
    uint64_t cur = 0;
    uintptr_t slot = base + fw->dd_set_active_slot;
    if (remote_read(dd_pid, slot, &cur, sizeof(cur)) != 0 || cur != base + fw->dd_set_active) {
        dlog("SKIP dd_set_active: vtable slot %#lx = %#lx, expected %#lx\n",
             (unsigned long)slot, (unsigned long)cur, (unsigned long)(base + fw->dd_set_active));
        return 0;
    }
    put64(img + 0x4c8, base + fw->dd_set_active);
    put64(img + 0x4d0, base + fw->dd_on_user_changed);
    return slot;
}

static void dd_hook_set_active(pid_t dd_pid, uintptr_t slot, uintptr_t dd_cave) {
    uint64_t hook = dd_cave + DD_SYM_HOOK_SET_ACTIVE;
    uintptr_t page = slot & ~(uintptr_t)0x3fff;
    if (kernel_mprotect(dd_pid, (intptr_t)page, 0x4000, PROT_READ | PROT_WRITE) != 0) {
        dlog("FAIL mprotect dd_set_active slot @%#lx\n", (unsigned long)slot);
        return;
    }
    int wr = remote_write_d(dd_pid, slot, &hook, sizeof(hook));
    kernel_mprotect(dd_pid, (intptr_t)page, 0x4000, PROT_READ);
    if (wr) dlog("FAIL write dd_set_active slot @%#lx\n", (unsigned long)slot);
    else    dlog("hooked dd_set_active vtable slot @%#lx -> %#lx\n", (unsigned long)slot, (unsigned long)hook);
}

static void dd_hook_got_slot(pid_t dd_pid, uintptr_t slot, uint64_t hook, const char *name) {
    uintptr_t page = slot & ~(uintptr_t)0x3fff;
    int old_prot = kernel_get_vmem_protection(dd_pid, (intptr_t)page, 0x4000);
    if (kernel_mprotect(dd_pid, (intptr_t)page, 0x4000, PROT_READ | PROT_WRITE) != 0) {
        dlog("FAIL mprotect %s GOT slot @%#lx\n", name, (unsigned long)slot);
        return;
    }
    int wr = remote_write_d(dd_pid, slot, &hook, sizeof(hook));
    if (old_prot >= 0) kernel_mprotect(dd_pid, (intptr_t)page, 0x4000, old_prot);
    if (wr) dlog("FAIL write %s GOT slot @%#lx\n", name, (unsigned long)slot);
    else    dlog("hooked %s GOT slot @%#lx -> %#lx\n", name, (unsigned long)slot, (unsigned long)hook);
}

static int read_token_config(char *tok_out, size_t tok_cap, char *type_out, size_t type_cap, uint32_t *raw_mode_out) {
    FILE *f = fopen(TOKEN_PATH, "rb");
    if (!f) {
        dlog("missing %s\n", TOKEN_PATH);
        return -1;
    }
    char buf[512];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = '\0';
    while (n > 0 && (buf[n - 1] == '\r' || buf[n - 1] == '\n' || buf[n - 1] == ' ' || buf[n - 1] == '\t'))
        buf[--n] = '\0';

    /* Optional mode.txt (default: raw) */
    int want_raw = 1;
    FILE *mf = fopen(MODE_PATH, "rb");
    if (mf) {
        char mb[32];
        size_t mn = fread(mb, 1, sizeof(mb) - 1, mf);
        fclose(mf);
        mb[mn] = '\0';
        if (strncasecmp(mb, "bearer", 6) == 0) want_raw = 0;
        else if (strncasecmp(mb, "raw", 3) == 0) want_raw = 1;
    }

    const char *p = buf;
    if (strncasecmp(p, "Bearer ", 7) == 0) {
        p += 7;
        want_raw = 0;
    } else if (strncasecmp(p, "raw ", 4) == 0) {
        p += 4;
        want_raw = 1;
    }

    if (*p == '\0' || strlen(p) >= tok_cap) {
        dlog("invalid token length\n");
        return -1;
    }
    strncpy(tok_out, p, tok_cap - 1);
    tok_out[tok_cap - 1] = '\0';
    if (want_raw) {
        type_out[0] = '\0';
        *raw_mode_out = 1;
    } else {
        strncpy(type_out, "Bearer", type_cap - 1);
        type_out[type_cap - 1] = '\0';
        *raw_mode_out = 0;
    }
    return 0;
}

/* ---- Single instance ------------------------------------------------------
 * The pid file holds "pid marker_addr m0 m1". A newer copy reads m0/m1 back from
 * the old pid at marker_addr before touching it: pids are reused across reboots,
 * and every elfldr payload (kstuff, ftpsrv, ...) is named "payload.elf", so a bare
 * pid is not enough to know what we would be killing. */
static volatile uint64_t g_instance_marker[2];
static char g_replace_note[200];

static int pid_alive(pid_t pid) { return kill(pid, 0) == 0 || errno == EPERM; }

static int wait_pid_gone(pid_t pid, int ms) {
    for (int t = 0; t < ms; t += 100) {
        if (!pid_alive(pid)) return 1;
        usleep(100000);
    }
    return !pid_alive(pid);
}

/* Stop an older copy: ask it to shut down (STOP_PATH), then SIGKILL as a fallback.
 * Returns -1 only when a verified older copy is still alive afterwards. */
static int replace_previous_instance(void) {
    FILE *pf = fopen(PID_PATH, "rb");
    if (!pf) return 0;
    int old_pid = 0;
    unsigned long addr = 0;
    unsigned long long m0 = 0, m1 = 0;
    int n = fscanf(pf, "%d %lx %llx %llx", &old_pid, &addr, &m0, &m1);
    fclose(pf);
    if (n < 1 || old_pid <= 1 || old_pid == (int)getpid() || !pid_alive(old_pid)) return 0;

    uint64_t seen[2] = {0, 0};
    if (n != 4 || !addr || mdbg_copyout(old_pid, (intptr_t)addr, seen, sizeof(seen)) != 0 ||
        seen[0] != m0 || seen[1] != m1) {
        snprintf(g_replace_note, sizeof(g_replace_note),
                 "pid file names pid %d, which is not a running ps5-discord-ng — left alone", old_pid);
        return 0;
    }

    FILE *sf = fopen(STOP_PATH, "wb");
    if (sf) { fprintf(sf, "%d\n", old_pid); fclose(sf); }
    int gone = wait_pid_gone(old_pid, 8000), killed = 0;
    if (!gone) {
        kill((pid_t)old_pid, SIGKILL);
        killed = 1;
        gone = wait_pid_gone(old_pid, 5000);
    }
    unlink(STOP_PATH);
    snprintf(g_replace_note, sizeof(g_replace_note), "previous copy pid %d %s", old_pid,
             !gone ? "is still alive after SIGKILL" : killed ? "killed (did not stop on request)"
                                                           : "stopped on request");
    return gone ? 0 : -1;
}

static void write_pid_file(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    g_instance_marker[0] = ((uint64_t)ts.tv_sec << 32) ^ (uint64_t)ts.tv_nsec ^ 0x44534e47u;
    g_instance_marker[1] = ((uint64_t)getpid() << 40) ^ (uint64_t)time(NULL) ^ (uintptr_t)&ts;
    FILE *pf = fopen(PID_PATH, "wb");
    if (!pf) return;
    fprintf(pf, "%d %lx %llx %llx\n", (int)getpid(), (unsigned long)(uintptr_t)g_instance_marker,
            (unsigned long long)g_instance_marker[0], (unsigned long long)g_instance_marker[1]);
    fclose(pf);
}

/* Called from the watcher: has a newer copy asked this one to stop? */
static int stop_requested(void) {
    FILE *f = fopen(STOP_PATH, "rb");
    if (!f) return 0;
    int pid = 0;
    int mine = fscanf(f, "%d", &pid) == 1 && pid == (int)getpid();
    fclose(f);
    return mine;
}

static volatile int g_gw_stopped = 0;
static void *gw_stop_thread(void *arg) {
    (void)arg;
    stream_gw_stop_all();   /* ends any Go Live session, which closes Avcap2 */
    g_gw_stopped = 1;
    return NULL;
}

/* Release what this process owns, then exit. Hooks and caves stay in the target
 * processes; the newer copy moves the SceShellUI and ScePartyDaemon hooks to its
 * own caves and reuses the others. */
static void shutdown_and_exit(const char *why) {
    dlog("%s — shutting down\n", why);
    g_stream_http_stop = 1;
    pthread_t t;
    if (pthread_create(&t, NULL, gw_stop_thread, NULL) == 0) {
        pthread_detach(t);
        for (int i = 0; i < 40 && !g_gw_stopped; i++) usleep(100000);
    }
    dlog("exiting (gateway %s)\n", g_gw_stopped ? "stopped" : "did not stop within 4 s");
    stream_log_close();
    _exit(0);
}

/* Set by the web panel's sign-out; the watcher loop then exits the payload. */
static volatile int g_signed_out = 0;

/* POST /api/logout: end this console's Discord session, forget the saved
 * sign-in, and let the watcher close the payload. The next launch shows the
 * sign-in page. */
static int web_logout(char *msg, size_t cap) {
    stream_gw_stop_all(); /* close our gateway first so it doesn't report a revoked token */

    struct vault_creds c;
    vault_zero(&c);
    int have = (vault_load(&c) == 0);
    /* A pasted token is another device's login: revoking it would sign that
     * device out too, so only QR sign-ins (this console's own session) are ended. */
    int own_session = have && c.raw_mode && strcmp(c.username, "manual") && strcmp(c.username, "migrated");
    int revoked = 0;
    if (own_session) {
        char hdrs[4096];
        snprintf(hdrs, sizeof(hdrs),
            "Authorization: %s\r\n"
            "Origin: https://discord.com\r\n"
            "Referer: https://discord.com/channels/@me\r\n"
            "%s"
            "Content-Type: application/json\r\n",
            c.token, dng_ident_rest_headers());
        char *body = NULL;
        int st = stream_https_request("discord.com", "POST", "/api/v9/auth/logout", hdrs,
                                      "{\"provider\":null,\"voip_provider\":null}", &body, 4096);
        free(body);
        memset(hdrs, 0, sizeof(hdrs));
        revoked = (st == 200 || st == 204);
        dlog("sign-out: Discord session %s (HTTP %d)\n", revoked ? "ended" : "NOT ended", st);
    }
    vault_zero(&c);

    if (unlink(VAULT_PATH) != 0 && errno != ENOENT) {
        dlog("sign-out: could not remove vault.bin (errno %d)\n", errno);
        snprintf(msg, cap, "Could not remove the saved sign-in from this PS5.");
        return -1;
    }
    unlink(TOKEN_PATH);
    unlink(MODE_PATH);
    unlink(REAUTH_PATH);

    if (!have || revoked)
        snprintf(msg, cap, "Signed out. Returning to the sign-in page...");
    else if (own_session)
        snprintf(msg, cap, "Signed out on this PS5, but Discord could not be reached to end the session. "
                           "Remove it under Discord Settings > Devices. Returning to the sign-in page...");
    else
        snprintf(msg, cap, "Signed out on this PS5. Your token came from another device, which stays signed in. "
                           "Returning to the sign-in page...");
    dng_notify("Discord NG: signed out. Open the web page to sign in again.");
    g_signed_out = 1;
    return 0;
}

/* Log the gateway IDENTIFY ShellUI's own Discord client last sent, as captured
 * (token already redacted) by hook_send_text in caves/shellui_cave.c. */
#define SH_CTX_IDENT_SEQ 0x1a0u
#define SH_IDENT_OFF     0xC80u
#define SH_IDENT_CAP     0x380u
static void log_shellui_identify(pid_t shell_pid, uintptr_t sh_cave, uint32_t *last_seq) {
    static uint32_t last_stale;
    uint32_t hdr[3] = {0, 0, 0}; /* ident_seq, ident_len, ident_stale */
    if (remote_read(shell_pid, sh_cave + SH_CTX_IDENT_SEQ, hdr, sizeof(hdr))) return;
    if (hdr[2] != last_stale) {
        last_stale = hdr[2];
        if (hdr[2]) dlog("ShellUI sent an old Discord token; replaced it with the current one (%u so far)\n", hdr[2]);
    }
    if (hdr[0] == *last_seq) return;
    *last_seq = hdr[0];
    char buf[SH_IDENT_CAP];
    uint32_t n = hdr[1] < SH_IDENT_CAP - 1 ? hdr[1] : SH_IDENT_CAP - 1;
    if (remote_read(shell_pid, sh_cave + SH_IDENT_OFF, buf, n)) return;
    buf[n] = '\0';
    dlog("ShellUI Discord IDENTIFY #%u: %s\n", hdr[0], buf);
}

static void write_state_file(pid_t shell_pid, pid_t party_pid,
                             uintptr_t da_base, uintptr_t mono_base, uintptr_t sh_cave,
                             uintptr_t pd_base, uintptr_t pd_cave) {
    FILE *sf = fopen(STATE_PATH, "wb");
    if (sf) {
        fprintf(sf, "shell_pid=%d\nparty_pid=%d\nda_base=0x%lx\nmono_base=0x%lx\nsh_cave=0x%lx\npd_base=0x%lx\npd_cave=0x%lx\n",
                shell_pid, party_pid, (unsigned long)da_base, (unsigned long)mono_base,
                (unsigned long)sh_cave, (unsigned long)pd_base, (unsigned long)pd_cave);
        fclose(sf);
    }
}

/* Sleep while still answering the Hermes cave's patch requests: once the hook is
 * in, an NPXS40036 evaluated while the watcher waits would otherwise time out
 * in the cave (~2 s) and load unpatched. */
static void sleep_serving_hermes(pid_t pid, unsigned ms) {
    for (unsigned t = 0; t < ms; t += 20) {
        hermes_ui_poll(pid, remote_read, remote_write_live);
        usleep(20000);
    }
}

/* After a SceShellUI respawn the PS5 evaluates the Voice Chat panel early, before
 * DiscordAccessor/Mono are ready for the full install. Put only the Hermes hook in
 * as soon as libhermes is mapped (it touches nothing but libhermes' vtable slot and
 * a fresh RWX mapping), so the panel goes through it. Returns 1 if installed. */
static int install_hermes_early(pid_t pid) {
    if (sys_ptrace(PT_ATTACH, pid, 0, 0) || waitpid(pid, 0, 0) == -1) {
        dlog("early Hermes hook: attach failed (pid=%d)\n", (int)pid);
        return 0;
    }
    uintptr_t g = gadget_of(pid);
    int ok = g && hermes_ui_install(pid, g, remote_mmap_rwx, remote_read, remote_write_d) == 0;
    sys_ptrace(PT_DETACH, pid, 0, 0);
    return ok;
}

static int install_shellui(pid_t shell_pid, const struct fw_profile *fw,
                           const char *token, const char *tok_type, uint32_t raw_mode,
                           uintptr_t *da_out, uintptr_t *mono_out, uintptr_t *cave_out) {
    if (sys_ptrace(PT_ATTACH, shell_pid, 0, 0) || waitpid(shell_pid, 0, 0) == -1) {
        dlog("FAIL attach SceShellUI (pid=%d)\n", shell_pid);
        return -1;
    }

    uint32_t h_da = 0, h_mono = 0;
    if (kernel_dynlib_handle(shell_pid, "Sce.Vsh.DiscordAccessor.dll.sprx", &h_da) ||
        kernel_dynlib_handle(shell_pid, "libmonosgen-2.0.sprx", &h_mono)) {
        dlog("FAIL dynlib handle in SceShellUI\n");
        sys_ptrace(PT_DETACH, shell_pid, 0, 0);
        return -1;
    }
    uintptr_t da_base = kernel_dynlib_mapbase_addr(shell_pid, h_da);
    uintptr_t mono_base = kernel_dynlib_mapbase_addr(shell_pid, h_mono);
    uintptr_t g = gadget_of(shell_pid);
    dlog("SceShellUI: pid=%d da=%#lx mono=%#lx gadget=%#lx\n",
         shell_pid, (unsigned long)da_base, (unsigned long)mono_base, (unsigned long)g);
    if (!da_base || !mono_base || !g) {
        sys_ptrace(PT_DETACH, shell_pid, 0, 0);
        return -1;
    }
    uintptr_t sh_cave = remote_mmap_rwx(shell_pid, g, SH_CAVE_SIZE);
    if (!sh_cave) {
        sys_ptrace(PT_DETACH, shell_pid, 0, 0);
        return -1;
    }
    dlog("SceShellUI RWX cave @%#lx\n", (unsigned long)sh_cave);

    _Static_assert(sizeof(shellui_cave_bin) <= TRAMP_GET_AVAIL_OFF, "ShellUI cave code overlaps its trampolines");
    uint8_t *img = calloc(1, SH_CAVE_SIZE);
    memcpy(img, shellui_cave_bin, sizeof(shellui_cave_bin));

    /* Trampoline 1: GetAvailabilityInfo (first 20 bytes) */
    uint8_t *t1 = img + TRAMP_GET_AVAIL_OFF;
    const uint8_t t1_head[7] = {0x55,0x48,0x89,0xe5,0x41,0x56,0x53};
    memcpy(t1, t1_head, 7); t1 += 7;
    *t1++ = 0x48; *t1++ = 0xb8; put64(t1, da_base + fw->da_avail_flag); t1 += 8;
    *t1++ = 0x80; *t1++ = 0x38; *t1++ = 0x00;
    const uint8_t t1_mid[6] = {0x49,0x89,0xf6,0x48,0x89,0xfb};
    memcpy(t1, t1_mid, 6); t1 += 6;
    make_abs_jmp14(t1, da_base + fw->da_get_avail + 20, 14);

    /* Trampoline 2: sceMsgSendTextMessageDiscord (first 16 bytes) */
    const uint8_t orig_send[16] = {0x55,0x48,0x8b,0xec,0x48,0x83,0xec,0x10,0x48,0x89,0x7d,0xf8,0x48,0x89,0x75,0xf0};
    uint8_t *t2 = img + TRAMP_SEND_TEXT_OFF;
    memcpy(t2, orig_send, 16);
    make_abs_jmp14(t2 + 16, da_base + fw->da_send_text + 16, 14);

    /* Populate shellui_ctx at offset 0 (DSCNGSH2 — no gateway frame log) */
    memcpy(img + 0x00, "DSCNGSH2", 8);
    put64(img + 0x08, da_base);
    put64(img + 0x10, mono_base + fw->mono_domain_get);
    put64(img + 0x18, mono_base + fw->mono_string_new);
    put64(img + 0x20, mono_base + fw->mono_wbarrier);
    put64(img + 0x28, sh_cave + TRAMP_GET_AVAIL_OFF);
    put64(img + 0x30, sh_cave + TRAMP_SEND_TEXT_OFF);
    put64(img + 0x38, da_base + fw->da_on_np_state);
    put32(img + 0x78, raw_mode);
    put32(img + 0x7c, fw->csus_is_dword);
    memcpy(img + 0x80, token, strlen(token) + 1);
    memcpy(img + 0x180, tok_type, strlen(tok_type) + 1);
    {
        const char *wp = dng_ident_web_properties();
        size_t wlen = strlen(wp);
        if (wlen < SH_WEB_PROPS_CAP) memcpy(img + SH_WEB_PROPS_OFF, wp, wlen + 1);
    }

    if (remote_write_d(shell_pid, sh_cave, img, SH_CAVE_SIZE)) {
        dlog("FAIL write SceShellUI cave\n");
        free(img);
        sys_ptrace(PT_DETACH, shell_pid, 0, 0);
        return -1;
    }
    free(img);

    const uint8_t o_signin[14] = {0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x53,0x48,0x83,0xec,0x28,0x4c};
    const uint8_t o_chk[14]    = {0x55,0x48,0x89,0xe5,0x53,0x48,0x83,0xec,0x68,0x48,0x89,0x7d,0xe8,0x48};
    const uint8_t o_tok[14]    = {0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x53,0x48,0x83,0xec,0x28,0x4c};
    const uint8_t o_link[14]   = {0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x48,0x83,0xec,0x70,0x4c,0x8b,0x35};

    patch_fn(shell_pid, da_base + fw->da_is_signin,   o_signin,   14, sh_cave + SH_SYM_HOOK_IS_SIGNIN,   "da_is_signin");
    patch_fn(shell_pid, da_base + fw->da_check_avail, o_chk,      14, sh_cave + SH_SYM_HOOK_CHECK_AVAIL, "da_check_avail");
    patch_fn(shell_pid, da_base + fw->da_get_avail,   fw->o_geta, 20, sh_cave + SH_SYM_HOOK_GET_AVAIL,   "da_get_avail");
    patch_fn(shell_pid, da_base + fw->da_get_token,   o_tok,      14, sh_cave + SH_SYM_HOOK_GET_TOKEN,   "da_get_token");
    patch_fn(shell_pid, da_base + fw->da_send_text,   orig_send,  16, sh_cave + SH_SYM_HOOK_SEND_TEXT,   "da_send_text");
    patch_fn(shell_pid, da_base + fw->da_get_link_st, o_link,     14, sh_cave + SH_SYM_HOOK_KEEP_ALIVE,  "da_get_link_st");
    patch_fn(shell_pid, da_base + fw->da_get_csus_st, fw->o_csus, 15, sh_cave + SH_SYM_HOOK_KEEP_ALIVE,  "da_get_csus_st");

    if (hermes_ui_install(shell_pid, g, remote_mmap_rwx, remote_read, remote_write_d) == 0) {
        dlog("Hermes Voice Chat Go Live UI hook installed\n");
    } else {
        dlog("WARN: Hermes UI hook skipped (web UI fallback on :%d)\n", SETUP_HTTP_PORT);
    }

    sys_ptrace(PT_DETACH, shell_pid, 0, 0);
    dlog("SceShellUI detached OK\n");
    if (da_out) *da_out = da_base;
    if (mono_out) *mono_out = mono_base;
    if (cave_out) *cave_out = sh_cave;
    return 0;
}

static int install_party(pid_t party_pid, const struct fw_profile *fw,
                         const char *token, const char *tok_type,
                         uintptr_t *pd_out, uintptr_t *cave_out) {
    if (sys_ptrace(PT_ATTACH, party_pid, 0, 0) || waitpid(party_pid, 0, 0) == -1) {
        dlog("FAIL attach ScePartyDaemon (pid=%d)\n", party_pid);
        return -1;
    }

    uintptr_t pd_base = kernel_dynlib_mapbase_addr(party_pid, 0);
    uintptr_t g = gadget_of(party_pid);
    dlog("ScePartyDaemon: pid=%d eboot=%#lx gadget=%#lx\n",
         party_pid, (unsigned long)pd_base, (unsigned long)g);
    if (!pd_base || !g) {
        sys_ptrace(PT_DETACH, party_pid, 0, 0);
        return -1;
    }
    uintptr_t pd_cave = remote_mmap_rwx(party_pid, g, PD_CAVE_SIZE);
    if (!pd_cave) {
        sys_ptrace(PT_DETACH, party_pid, 0, 0);
        return -1;
    }
    dlog("ScePartyDaemon RWX cave @%#lx\n", (unsigned long)pd_cave);

    uint8_t *img = calloc(1, PD_CAVE_SIZE);
    memcpy(img, party_cave_bin, sizeof(party_cave_bin));

    /* Trampoline: GetUserContext (first 18 bytes) */
    uint8_t *tu = img + TRAMP_USERCTX_OFF;
    const uint8_t tu_head[11] = {0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x48,0x83,0xec,0x20};
    memcpy(tu, tu_head, 11); tu += 11;
    *tu++ = 0x49; *tu++ = 0xbe; put64(tu, pd_base + fw->pd_canary_ptr); tu += 8;
    *tu++ = 0x4d; *tu++ = 0x8b; *tu++ = 0x36;
    make_abs_jmp14(tu, pd_base + fw->pd_get_userctx + 18, 14);

    memcpy(img + 0x00, "DSCNGPD1", 8);
    put64(img + 0x08, pd_base);
    put64(img + 0x10, pd_base + fw->pd_on_csus);
    put64(img + 0x18, pd_base + fw->pd_str_assign);
    put64(img + 0x20, pd_base + fw->pd_get_sec);
    put64(img + 0x28, pd_cave + TRAMP_USERCTX_OFF);
    put32(img + 0x4c, fw->csus_is_dword);
    memcpy(img + 0x50, token, strlen(token) + 1);
    memcpy(img + 0x150, tok_type, strlen(tok_type) + 1);

    if (remote_write_d(party_pid, pd_cave, img, PD_CAVE_SIZE)) {
        dlog("FAIL write ScePartyDaemon cave\n");
        free(img);
        sys_ptrace(PT_DETACH, party_pid, 0, 0);
        return -1;
    }
    free(img);

    const uint8_t o_join[14] = {0x55,0x48,0x89,0xe5,0x53,0x50,0x83,0x7f,0x18,0x00,0x74,0x14,0x48,0x8d};
    const uint8_t o_tjob[14] = {0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x41,0x54,0x53,0x48,0x83,0xec};

    patch_fn(party_pid, pd_base + fw->pd_join_start,  o_join,     14, pd_cave + PD_SYM_HOOK_JOIN_START,   "pd_join_start");
    patch_fn(party_pid, pd_base + fw->pd_get_userctx, fw->o_uctx, 18, pd_cave + PD_SYM_HOOK_GET_USER_CTX, "pd_get_user_ctx");
    patch_fn(party_pid, pd_base + fw->pd_token_job,   o_tjob,     14, pd_cave + PD_SYM_HOOK_TOKEN_JOB_RUN,"pd_token_job");

    sys_ptrace(PT_DETACH, party_pid, 0, 0);
    dlog("ScePartyDaemon detached OK\n");
    if (pd_out) *pd_out = pd_base;
    if (cave_out) *cave_out = pd_cave;
    return 0;
}

int main(void) {
    kmem_lock_enable();

    /* Seamless migration from legacy /data/discord_ng/ folder */
    if (access(DATA_DIR, F_OK) != 0 && access("/data/discord_ng", F_OK) == 0) {
        rename("/data/discord_ng", DATA_DIR);
    }
    mkdir(DATA_DIR, 0700);
    chmod(DATA_DIR, 0700);

    /* Replace any previous ps5-discord-ng instance (verified by pid-file marker).
     * Two copies fight over the same hooks, caves and :8099, so never run beside one. */
    if (replace_previous_instance() != 0) {
        dng_notify("ps5-discord-ng: the previous copy would not exit. Reboot the console, then send it again.");
        FILE *lf = fopen(LOG_PATH, "ab");
        if (lf) { fprintf(lf, "[discord-ng] NOT STARTING: %s\n", g_replace_note); fclose(lf); }
        return 1;
    }
    write_pid_file();

    /* Remove legacy log filenames from pre-26.12.2a builds */
    unlink(DATA_DIR "/discord_ng.log");
    unlink(DATA_DIR "/stream.log");

    stream_log_init(LOG_PATH);
    dlog("ps5-discord-ng %s starting...\n", DNG_VERSION_FULL);
    if (g_replace_note[0]) dlog("%s\n", g_replace_note);

    const struct fw_profile *fw = select_fw_profile();
    if (!fw) {
        dlog("abort: unsupported firmware %#x (supported: 11.00, 11.20, 11.40, 11.60, 12.00, 12.02, 12.20, 12.40, 12.60, 12.70, 13.xx)\n", kernel_get_fw_version());
        stream_log_close();
        return 1;
    }
    dlog("detected FW %s (csus_is_dword=%u)\n", fw->name, fw->csus_is_dword);

    if (libressl_init() != 0) {
        dlog("abort: failed to load libSceLibreSsl3.sprx: %s\n", g_ssl_err);
        stream_log_close();
        return 1;
    }

    struct vault_creds creds;
    vault_zero(&creds);

    int force_reauth = (access(REAUTH_PATH, F_OK) == 0);
    if (force_reauth) unlink(REAUTH_PATH);

    /* 1. Try encrypted vault, 2. Migrate legacy plaintext token.txt, 3. Launch one-shot QR setup page */
    if (!force_reauth && vault_load(&creds) == 0) {
        dlog("loaded encrypted vault (raw_mode=%u)\n", creds.raw_mode);
    } else if (!force_reauth && read_token_config(creds.token, sizeof(creds.token), (char[32]){0}, 32, &creds.raw_mode) == 0) {
        snprintf(creds.username, sizeof(creds.username), "migrated");
        if (vault_save(&creds) == 0) {
            unlink(TOKEN_PATH);
            unlink(MODE_PATH);
            dlog("migrated plaintext token.txt -> encrypted vault.bin (removed plaintext)\n");
        }
    } else {
        dlog("no saved vault — starting one-shot setup page on port %d\n", SETUP_HTTP_PORT);
        if (setup_http_run(&creds) != 0) {
            dlog("abort: setup failed\n");
            stream_log_close();
            return 1;
        }
        dlog("setup complete (raw_mode=%u)\n", creds.raw_mode);
    }

    char token[256] = {0}, tok_type[32] = {0};
    uint32_t raw_mode = creds.raw_mode;
    snprintf(token, sizeof(token), "%s", creds.token);
    log_redact_secret(token);
    if (strcmp(creds.username, "manual") && strcmp(creds.username, "migrated"))
        log_redact_secret(creds.username);
    if (!raw_mode) snprintf(tok_type, sizeof(tok_type), "Bearer");
    vault_zero(&creds);
    dlog("using token (%zu chars), type='%s', raw_mode=%u\n", strlen(token), tok_type, raw_mode);

    pid_t shell_pid = find_pid("SceShellUI");
    pid_t party_pid = find_pid("ScePartyDaemon");
    dlog("pids: SceShellUI=%d ScePartyDaemon=%d\n", shell_pid, party_pid);
    if (shell_pid < 0 || party_pid < 0) {
        dlog("abort: missing target process\n");
        stream_log_close();
        return 2;
    }

    uintptr_t da_base = 0, mono_base = 0, sh_cave = 0;
    uintptr_t pd_base = 0, pd_cave = 0;

    /* ---- 1. Install into SceShellUI ---- */
    if (install_shellui(shell_pid, fw, token, tok_type, raw_mode, &da_base, &mono_base, &sh_cave) != 0)
        goto done;

    /* ---- 2. Install into ScePartyDaemon ---- */
    if (install_party(party_pid, fw, token, tok_type, &pd_base, &pd_cave) != 0)
        goto done;

    memset(token, 0, sizeof(token));

    /* Start integrated native Go Live + Rich Presence engine (Avcap2 + Opus + DAVE) + control API on :8099 */
    if (stream_avcap_global_init() == 0) {
        dlog("Go Live Avcap2 initialized\n");
    } else {
        dlog("WARN: Go Live Avcap2 init failed\n");
    }
    stream_http_set_logout_handler(web_logout);
    if (stream_gw_start() == 0) {
        pthread_t http_thr;
        if (pthread_create(&http_thr, NULL, go_live_http_thread, NULL) == 0) {
            pthread_detach(http_thr);
            dlog("Go Live engine + UI started on :%d\n", SETUP_HTTP_PORT);
        }
    } else {
        dlog("WARN: Go Live gateway failed to start\n");
    }

    /* Non-blocking startup DNS diagnostic (helps spot nanoDNS / PSN blocker issues) */
    {
        pthread_t dns_thr;
        if (pthread_create(&dns_thr, NULL, dns_diag_thread, NULL) == 0)
            pthread_detach(dns_thr);
    }

    /* Write state file for PC status reader */
    write_state_file(shell_pid, party_pid, da_base, mono_base, sh_cave, pd_base, pd_cave);
    dlog("DONE — entering resident DAVE + ShellUI respawn watcher\n");

    /* Resident watcher: whenever SceDiscordDaemon loads libdiscord.sprx, patch
     * max_dave_protocol_version (+0xd6997) AND install discord_cave for
     * simultaneous Game Base voice + Go Live streaming! */
    const uint8_t dave_orig[6]  = {0x8b, 0xb3, 0xd8, 0x01, 0x00, 0x00};
    const uint8_t dave_patch[6] = {0xbe, 0x01, 0x00, 0x00, 0x00, 0x90};
    const uint8_t o_ws_poll[17] = {0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x41,0x55,0x41,0x54,0x53,
                                   0x48,0x83,0xe4,0xe0};
    const uint8_t o_gw_on_msg[17] = {0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x41,0x55,0x41,0x54,0x53,
                                     0x48,0x83,0xec,0x58};
    const uint8_t o_on_sc[20]   = {0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x41,0x55,0x41,0x54,0x53,
                                   0x48,0x81,0xec,0x98,0x00,0x00,0x00};
    const uint8_t o_on_ssu[16]  = {0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x53,
                                   0x48,0x81,0xec,0xa8,0x00,0x00,0x00};
    uintptr_t last_ld_base = 0;
    int ld_miss_cnt = 0;
    unsigned proc_tick = 0;
    time_t last_shell_restart = 0;
    int shell_restart_burst = 0;
    int shell_reinstall_disabled = 0;
    uint32_t last_ident_seq = 0;

    /* The Voice Chat panel (NPXS40036) is loaded when the PS5 user signs in, usually
     * before this payload runs, so the Go Live button used to need a sign-out/in.
     * If our hook has not seen the panel in this SceShellUI yet, reload the Home
     * screen once (the system respawns SceShellUI, the watcher below reinstalls and
     * the panel loads again through the hook). Only while no game or app is open;
     * gives up after HOME_RELOAD_WINDOW s. Opt out: create HOME_RELOAD_OPTOUT. */
#define HOME_RELOAD_OPTOUT "/data/discord-ng/no-home-reload"
#define HOME_RELOAD_WINDOW 180
#define HOME_RELOAD_DELAY  5
    int home_reload_pending = 0, home_reload_waiting_noted = 0, home_reload_done = 0;
    time_t home_reload_deadline = 0, home_reload_at = 0;
    {
        struct stat hst;
        int inj = hermes_ui_ac_injected(shell_pid, remote_read);
        if (stat(HOME_RELOAD_OPTOUT, &hst) == 0) {
            dlog("home reload: disabled by %s\n", HOME_RELOAD_OPTOUT);
        } else if (inj == 0) {
            home_reload_pending = 1;
            home_reload_deadline = time(NULL) + HOME_RELOAD_WINDOW;
            dlog("home reload: Voice Chat panel not hooked yet in this ShellUI, reloading the Home screen once no game/app is open\n");
        } else {
            dlog("home reload: not needed (panel hooked=%d)\n", inj);
        }
    }

    for (;;) {
        hermes_ui_poll(shell_pid, remote_read, remote_write_live);

        /* ~1 Hz crash/respawn detection for SceShellUI and ScePartyDaemon */
        if (++proc_tick >= 40u) {
            proc_tick = 0;
            if (stop_requested()) shutdown_and_exit("stop requested by a newer copy");
            if (home_reload_pending) {
                time_t now = time(NULL);
                char gtid[16] = {0}, gname[128] = {0};
                int busy = presence_detect_game(gtid, sizeof(gtid), gname, sizeof(gname), NULL);
                if (hermes_ui_ac_injected(shell_pid, remote_read) == 1) {
                    home_reload_pending = 0; /* panel opened and got hooked meanwhile */
                    dlog("home reload: not needed any more (panel hooked)\n");
                } else if (now >= home_reload_deadline) {
                    home_reload_pending = 0;
                    dlog("home reload: gave up after %d s (%s open)\n", HOME_RELOAD_WINDOW, busy ? gtid : "nothing");
                    dng_notify("Discord NG: to get the Go Live button, sign out of your PS5 user and back in once");
                } else if (busy) {
                    if (home_reload_at) {
                        home_reload_at = 0;
                        dlog("home reload: postponed, %s is open\n", gtid);
                    }
                    if (!home_reload_waiting_noted) {
                        home_reload_waiting_noted = 1;
                        dng_notify("Discord NG: close %s to add the Go Live button (the Home screen reloads once)",
                                   gname[0] ? gname : gtid);
                    }
                } else if (!home_reload_at) {
                    home_reload_at = now + HOME_RELOAD_DELAY;
                    dng_notify("Discord NG: reloading the Home screen in %d s to add the Go Live button",
                               HOME_RELOAD_DELAY);
                } else if (now >= home_reload_at) {
                    home_reload_pending = 0;
                    home_reload_done = 1;
                    dlog("home reload: restarting SceShellUI pid %d so the Voice Chat panel reloads through the hook\n",
                         (int)shell_pid);
                    if (kill(shell_pid, SIGKILL) != 0) {
                        home_reload_done = 0;
                        dlog("home reload: kill failed (errno %d)\n", errno);
                        dng_notify("Discord NG: to get the Go Live button, sign out of your PS5 user and back in once");
                    } else {
                        /* Catch the new SceShellUI within ~20 ms instead of at the next
                         * 1 s tick; the respawn check just below then hooks it early. */
                        for (int w = 0; w < 500; w++) {
                            pid_t q = find_pid("SceShellUI");
                            if (q > 0 && q != shell_pid) break;
                            usleep(20000);
                        }
                    }
                }
            }
            if (g_signed_out) {
                g_signed_out = 0;
                dlog("signed out from the web panel — switching back to setup page\n");
                g_stream_http_stop = 1;
                for (int w = 0; w < 40 && g_http_running; w++) usleep(100000);

                struct vault_creds rc;
                vault_zero(&rc);
                if (setup_http_run(&rc) != 0) {
                    shutdown_and_exit("re-sign-in setup failed");
                }
                dlog("re-sign-in complete (raw_mode=%u)\n", rc.raw_mode);

                char rtok[256] = {0}, rtype[32] = {0};
                uint32_t rraw = rc.raw_mode;
                raw_mode = rraw;
                snprintf(rtok, sizeof(rtok), "%s", rc.token);
                log_redact_secret(rtok);
                if (strcmp(rc.username, "manual") && strcmp(rc.username, "migrated"))
                    log_redact_secret(rc.username);
                if (!rraw) snprintf(rtype, sizeof(rtype), "Bearer");
                vault_zero(&rc);

                pid_t cur_sh = find_pid("SceShellUI");
                pid_t cur_pd = find_pid("ScePartyDaemon");
                if (cur_sh > 0) {
                    shell_pid = cur_sh;
                    install_shellui(shell_pid, fw, rtok, rtype, rraw, &da_base, &mono_base, &sh_cave);
                }
                if (cur_pd > 0) {
                    party_pid = cur_pd;
                    install_party(party_pid, fw, rtok, rtype, &pd_base, &pd_cave);
                }
                memset(rtok, 0, sizeof(rtok));
                write_state_file(shell_pid, party_pid, da_base, mono_base, sh_cave, pd_base, pd_cave);
                last_ident_seq = 0;

                g_stream_http_stop = 0;
                if (stream_gw_start() == 0) {
                    pthread_t http_thr;
                    if (pthread_create(&http_thr, NULL, go_live_http_thread, NULL) == 0) {
                        pthread_detach(http_thr);
                        dlog("Go Live engine + UI restarted on :%d\n", SETUP_HTTP_PORT);
                    }
                } else {
                    dlog("WARN: Go Live gateway failed to restart after re-sign-in\n");
                }
                continue;
            }
            pid_t np = find_pid("SceShellUI");
            if (np > 0 && np != shell_pid) {
                time_t now = time(NULL);
                if (last_shell_restart && (now - last_shell_restart) < 60) {
                    shell_restart_burst++;
                } else {
                    shell_restart_burst = 1;
                }
                last_shell_restart = now;
                hermes_ui_reset();
                shell_pid = np;

                if (shell_reinstall_disabled || shell_restart_burst >= 2) {
                    shell_reinstall_disabled = 1;
                    dlog("CRASH-LOOP GUARD: SceShellUI restarted %d times in <60s (pid=%d) — skipping reinstall to keep ShellUI stable\n",
                         shell_restart_burst, (int)np);
                    dng_notify("Discord NG %s: ShellUI crash loop detected — paused auto-reinstall", DNG_VERSION);
                } else {
                    dlog("SceShellUI crashed/restarted (new pid=%d) — waiting for modules...\n", (int)np);
                    /* Hook Hermes first, as soon as libhermes is mapped (polled every 50 ms
                     * for up to 30 s), so the Voice Chat panel loads through the hook. */
                    int early_hermes = 0;
                    for (int w = 0; w < 600; w++) {
                        uint32_t hh = 0;
                        if ((w % 10) == 0 && find_pid("SceShellUI") != np) break;
                        if (kernel_dynlib_handle(np, "libhermes-0.11.sprx", &hh) == 0) {
                            early_hermes = install_hermes_early(np);
                            dlog("early Hermes hook %s %d ms after the restart was seen\n",
                                 early_hermes ? "installed" : "FAILED", w * 50);
                            break;
                        }
                        usleep(50000);
                    }
                    /* Wait up to 30s for DiscordAccessor, libmonosgen, and libhermes to load */
                    int ready = 0;
                    for (int w = 0; w < 60; w++) {
                        uint32_t h1 = 0, h2 = 0, h3 = 0;
                        if (find_pid("SceShellUI") != np) break;
                        if (kernel_dynlib_handle(np, "Sce.Vsh.DiscordAccessor.dll.sprx", &h1) == 0 &&
                            kernel_dynlib_handle(np, "libmonosgen-2.0.sprx", &h2) == 0 &&
                            kernel_dynlib_handle(np, "libhermes-0.11.sprx", &h3) == 0) {
                            ready = 1;
                            break;
                        }
                        sleep_serving_hermes(np, 500);
                    }
                    /* Let SceShellUI finish initializing Mono/Hermes before attaching */
                    if (ready) {
                        sleep_serving_hermes(np, 3000);
                        if (find_pid("SceShellUI") != np) ready = 0;
                    }
                    if (ready) {
                        struct vault_creds rc;
                        vault_zero(&rc);
                        if (vault_load(&rc) == 0) {
                            char rtok[256] = {0}, rtype[32] = {0};
                            snprintf(rtok, sizeof(rtok), "%s", rc.token);
                            if (!rc.raw_mode) snprintf(rtype, sizeof(rtype), "Bearer");
                            uint32_t rraw = rc.raw_mode;
                            vault_zero(&rc);
                            int irc = install_shellui(shell_pid, fw, rtok, rtype, rraw, &da_base, &mono_base, &sh_cave);
                            memset(rtok, 0, sizeof(rtok));
                            if (irc == 0) {
                                write_state_file(shell_pid, party_pid, da_base, mono_base, sh_cave, pd_base, pd_cave);
                                dlog("Reinstalled into SceShellUI pid %d OK\n", (int)shell_pid);
                                if (home_reload_done)
                                    dng_notify("Discord NG %s: Go Live button ready in the Voice Chat panel", DNG_VERSION);
                                else
                                    dng_notify("Discord NG %s: Reinstalled after ShellUI restart", DNG_VERSION);
                                home_reload_done = 0;
                            } else {
                                dlog("FAIL reinstall into SceShellUI pid %d\n", (int)shell_pid);
                                dng_notify("Discord NG %s: ShellUI restarted, reinstall failed", DNG_VERSION);
                            }
                        } else {
                            dlog("FAIL reload vault on SceShellUI restart\n");
                        }
                    } else {
                        dlog("WARN: timed out waiting for SceShellUI pid %d modules\n", (int)shell_pid);
                    }
                }
            }

            pid_t pp = find_pid("ScePartyDaemon");
            if (pp > 0 && pp != party_pid) {
                dlog("ScePartyDaemon restarted (pid %d -> %d) — reinstalling...\n",
                     (int)party_pid, (int)pp);
                usleep(1000000);
                party_pid = pp;
                struct vault_creds rc;
                vault_zero(&rc);
                if (vault_load(&rc) == 0) {
                    char rtok[256] = {0}, rtype[32] = {0};
                    snprintf(rtok, sizeof(rtok), "%s", rc.token);
                    if (!rc.raw_mode) snprintf(rtype, sizeof(rtype), "Bearer");
                    vault_zero(&rc);
                    int irc = install_party(party_pid, fw, rtok, rtype, &pd_base, &pd_cave);
                    memset(rtok, 0, sizeof(rtok));
                    if (irc == 0) {
                        write_state_file(shell_pid, party_pid, da_base, mono_base, sh_cave, pd_base, pd_cave);
                        dlog("Reinstalled into ScePartyDaemon pid %d OK\n", (int)party_pid);
                    }
                }
            }

            /* Mirror Sony's own party / Discord daemon logs (read-only diagnostics) */
            if (pd_base && fw->pd_log_ring)
                syslog_pump_party(party_pid, pd_base + fw->pd_log_ring);
            if (sh_cave) log_shellui_identify(shell_pid, sh_cave, &last_ident_seq);
            if (last_ld_base && fw->ld_log_sink) {
                pid_t ddp = find_pid("SceDiscordDaemon");
                if (ddp > 0) syslog_pump_daemon(ddp, last_ld_base + fw->ld_log_sink);
            }
        }

        pid_t dd_pid = find_pid("SceDiscordDaemon");
        if (dd_pid > 0) {
            uint32_t h_ld = 0;
            if (kernel_dynlib_handle(dd_pid, "libdiscord.sprx", &h_ld) == 0) {
                ld_miss_cnt = 0;
                uintptr_t ld_base = kernel_dynlib_mapbase_addr(dd_pid, h_ld);
                if (ld_base && ld_base != last_ld_base) {
                    uintptr_t target = ld_base + fw->ld_max_dave;
                    uint8_t cur[6] = {0};
                    if (remote_read(dd_pid, target, cur, 6) == 0) {
                        int need_dave = (memcmp(cur, dave_orig, 6) == 0);
                        int already_dave = (memcmp(cur, dave_patch, 6) == 0);
                        if (need_dave || already_dave) {
                            uint8_t gw_cur[20] = {0};
                            int got_gw = (remote_read(dd_pid, ld_base + fw->ld_gw_send, gw_cur, sizeof(gw_cur)) == 0);
                            int need_cave = (got_gw && memcmp(gw_cur, fw->o_gw_send, sizeof(fw->o_gw_send)) == 0);

                            /* Fast path: already DAVE-patched AND cave already hooked — recover cave addr without PT_ATTACH! */
                            if (!need_dave && !need_cave && got_gw && gw_cur[0] == 0xff && gw_cur[1] == 0x25) {
                                uint64_t jmp_tgt = 0;
                                memcpy(&jmp_tgt, gw_cur + 6, 8);
                                if (jmp_tgt >= DD_SYM_HOOK_GW_SEND) {
                                    uintptr_t existing_cave = (uintptr_t)(jmp_tgt - DD_SYM_HOOK_GW_SEND);
                                    uint8_t magic[8] = {0};
                                    if (remote_read(dd_pid, existing_cave, magic, 8) == 0 &&
                                        memcmp(magic, "DSCNGDD1", 8) == 0) {
                                        stream_gw_set_daemon_bridge(dd_pid, (uint64_t)existing_cave);
                                        dlog("Re-attached existing SceDiscordDaemon bridge cave @%#lx\n", (unsigned long)existing_cave);
                                        last_ld_base = ld_base;
                                    }
                                }
                            } else if (need_dave || need_cave) {
                                if (!sys_ptrace(PT_ATTACH, dd_pid, 0, 0) && waitpid(dd_pid, 0, 0) != -1) {
                                    if (need_dave) {
                                        uintptr_t page = target & ~(uintptr_t)0x3fff;
                                        if (kernel_mprotect(dd_pid, (intptr_t)page, 0x4000, PROT_READ | PROT_WRITE | PROT_EXEC) == 0) {
                                            int wr = remote_write_d(dd_pid, target, dave_patch, 6);
                                            kernel_mprotect(dd_pid, (intptr_t)page, 0x4000, PROT_READ | PROT_EXEC);
                                            if (wr == 0) dlog("DAVE patched libdiscord.sprx @%#lx (+%#x)\n", (unsigned long)ld_base, fw->ld_max_dave);
                                        }
                                    }

                                    /* Install discord_cave for simultaneous Game Base voice + Go Live */
                                    if (need_cave) {
                                        uintptr_t g = gadget_of(dd_pid);
                                        uintptr_t dd_cave = g ? remote_mmap_rwx(dd_pid, g, DD_CAVE_SIZE) : 0;
                                        if (dd_cave) {
                                            uint8_t *img = calloc(1, DD_CAVE_SIZE);
                                            if (img) {
                                                _Static_assert(sizeof(discord_cave_bin) <= TRAMP_DD_GWSEND_OFF, "Discord cave code overlaps its trampolines");
                                                memcpy(img, discord_cave_bin, sizeof(discord_cave_bin));

                                                /* Trampoline 1: GatewaySocket::Send (20 bytes; reloc canary ptr) */
                                                uint8_t *tg = img + TRAMP_DD_GWSEND_OFF;
                                                memcpy(tg, fw->o_gw_send, 13); tg += 13;
                                                *tg++ = 0x49; *tg++ = 0xbf; put64(tg, ld_base + fw->ld_gw_canary_ptr); tg += 8;
                                                *tg++ = 0x4d; *tg++ = 0x8b; *tg++ = 0x3f;
                                                make_abs_jmp14(tg, ld_base + fw->ld_gw_send + 20u, 14);

                                                /* Trampoline 2: WebSocket::Poll (17 clean bytes) */
                                                uint8_t *tp = img + TRAMP_DD_WSPOLL_OFF;
                                                memcpy(tp, o_ws_poll, 17); tp += 17;
                                                make_abs_jmp14(tp, ld_base + fw->ld_ws_poll + 17u, 14);

                                                /* Trampoline 3: GatewaySocket::OnMessage (17 clean bytes) */
                                                uint8_t *to = img + TRAMP_DD_ONMSG_OFF;
                                                memcpy(to, o_gw_on_msg, 17); to += 17;
                                                make_abs_jmp14(to, ld_base + fw->ld_gw_on_msg + 17u, 14);

                                                memcpy(img + 0x00, "DSCNGDD1", 8);
                                                put64(img + 0x08, ld_base);
                                                put64(img + 0x10, dd_cave + TRAMP_DD_GWSEND_OFF);
                                                put64(img + 0x18, dd_cave + TRAMP_DD_WSPOLL_OFF);
                                                put64(img + 0x20, ld_base + fw->ld_ws_send_text);
                                                put64(img + 0x28, ld_base + fw->ld_json_get);
                                                put64(img + 0x30, ld_base + fw->ld_json_as_str);
                                                put64(img + 0x38, ld_base + fw->ld_free_sized);
                                                put32(img + 0x4c0, fw->ld_ws_state_off);
                                                put32(img + 0x4e8, raw_mode);
                                                put64(img + 0x4f0, dd_cave + TRAMP_DD_ONMSG_OFF);
                                                uint64_t fn_h2_add = 0, fn_h2_creq = 0;
                                                {
                                                    uint32_t h_http2 = 0;
                                                    if (kernel_dynlib_handle(dd_pid, "libSceHttp2.sprx", &h_http2) == 0 && h_http2) {
                                                        intptr_t a1 = kernel_dynlib_resolve(dd_pid, h_http2, "nrPfOE8TQu0");
                                                        intptr_t a2 = kernel_dynlib_resolve(dd_pid, h_http2, "mmyOCxQMVYQ");
                                                        if (a1) fn_h2_add  = (uint64_t)a1;
                                                        if (a2) fn_h2_creq = (uint64_t)a2;
                                                    }
                                                    put64(img + 0x500, fn_h2_add);
                                                    put64(img + 0x508, fn_h2_creq);
                                                }
                                                {
                                                    const char *wp = dng_ident_web_properties();
                                                    size_t wlen = strlen(wp);
                                                    if (wlen < DD_WEB_PROPS_CAP) memcpy(img + DD_WEB_PROPS_OFF, wp, wlen + 1);
                                                    const char *wb64 = dng_ident_web_super_props_b64();
                                                    size_t blen = strlen(wb64);
                                                    if (blen < DD_WEB_B64_PROPS_CAP) memcpy(img + DD_WEB_B64_PROPS_OFF, wb64, blen + 1);
                                                    const char *wua = dng_ident_user_agent();
                                                    size_t ulen = strlen(wua);
                                                    if (ulen < DD_WEB_UA_CAP) memcpy(img + DD_WEB_UA_OFF, wua, ulen + 1);
                                                }
                                                uintptr_t sa_slot = dd_prepare_set_active(dd_pid, fw, img);

                                                if (remote_write_d(dd_pid, dd_cave, img, DD_CAVE_SIZE) == 0) {
                                                    if (sa_slot) dd_hook_set_active(dd_pid, sa_slot, dd_cave);
                                                    if (fn_h2_add && fw->ld_got_http2_add_hdr)
                                                        dd_hook_got_slot(dd_pid, ld_base + fw->ld_got_http2_add_hdr, dd_cave + DD_SYM_HOOK_HTTP2_ADD_HDR, "ld_http2_add_hdr");
                                                    if (fn_h2_creq && fw->ld_got_http2_create_req)
                                                        dd_hook_got_slot(dd_pid, ld_base + fw->ld_got_http2_create_req, dd_cave + DD_SYM_HOOK_HTTP2_CREATE_REQ, "ld_http2_create_req");
                                                    patch_fn(dd_pid, ld_base + fw->ld_gw_send, fw->o_gw_send, 20, dd_cave + DD_SYM_HOOK_GW_SEND,                 "ld_gw_send");
                                                    patch_fn(dd_pid, ld_base + fw->ld_gw_on_msg, o_gw_on_msg, 17, dd_cave + DD_SYM_HOOK_GW_ON_MSG,               "ld_gw_on_msg");
                                                    patch_fn(dd_pid, ld_base + fw->ld_ws_poll, o_ws_poll,     17, dd_cave + DD_SYM_HOOK_WS_POLL,                 "ld_ws_poll");
                                                    patch_fn(dd_pid, ld_base + fw->ld_on_sc,   o_on_sc,       20, dd_cave + DD_SYM_HOOK_ON_STREAM_CREATE,        "ld_on_sc");
                                                    patch_fn(dd_pid, ld_base + fw->ld_on_ssu,  o_on_ssu,      16, dd_cave + DD_SYM_HOOK_ON_STREAM_SERVER_UPDATE, "ld_on_ssu");
                                                    stream_gw_set_daemon_bridge(dd_pid, (uint64_t)dd_cave);
                                                    dlog("Installed SceDiscordDaemon Go Live bridge cave @%#lx\n", (unsigned long)dd_cave);
                                                }
                                                free(img);
                                            }
                                        }
                                    }

                                    sys_ptrace(PT_DETACH, dd_pid, 0, 0);
                                    last_ld_base = ld_base;
                                }
                            }
                        }
                    }
                }
            } else {
                if (last_ld_base != 0 && ++ld_miss_cnt >= 30) {
                    stream_gw_set_daemon_bridge(0, 0);
                    last_ld_base = 0; /* unloaded between calls */
                    ld_miss_cnt = 0;
                }
            }
        }
        usleep(25000);
    }

done:
    stream_log_close();
    return 0;
}
