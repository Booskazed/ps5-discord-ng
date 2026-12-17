extern "C" {
#include "discord_ident.h"
#include "presence.h"
#include "stream_avcap.h"
#include "stream_dave.h"
#include "stream_gw.h"
#include "stream_log.h"
#include "stream_rtp.h"
#include "stream_ws.h"
}

#include <nlohmann/json.hpp>
#include <openssl/aead.h>
#include <openssl/sha.h>
#include <ps5/mdbg.h>

#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <map>
#include <pthread.h>
#include <string>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <time.h>
#include <unistd.h>
#include <vector>

using json = nlohmann::json;

extern "C" int sceKernelGetOpenPsId(uint8_t out[16]) __attribute__((weak));
extern "C" int ps5_bridge_write(pid_t pid, uintptr_t addr, const void *buf, size_t len);

/* ---- Vault reader (byte-for-byte compatible with src/vault.c) ---- */
static const uint8_t VAULT_MAGIC[8] = {'D','S','C','N','G','V','0','1'};
#define VAULT_PATH "/data/discord-ng/vault.bin"
#define TOKEN_FALLBACK_PATH "/data/discord-ng/token.txt"
#define REAUTH_PATH "/data/discord-ng/reauth"

struct vault_creds {
    uint32_t raw_mode;
    char token[256];
    char username[64];
};

struct vault_file_hdr {
    uint8_t  magic[8];
    uint8_t  salt[16];
    uint8_t  iv[12];
    uint32_t ct_len;
    uint8_t  tag[16];
};

static void vault_get_console_id(uint8_t out[16]) {
    memset(out, 0, 16);
    if (sceKernelGetOpenPsId && sceKernelGetOpenPsId(out) == 0) {
        int nz = 0;
        for (int i = 0; i < 16; i++) nz |= out[i];
        if (nz) return;
    }
    char uuid[64] = {0};
    size_t sz = sizeof(uuid);
    if (sysctlbyname("kern.hostuuid", uuid, &sz, NULL, 0) == 0 && sz > 0) {
        uint8_t h[32];
        SHA256((const uint8_t *)uuid, sz, h);
        memcpy(out, h, 16);
    }
}

static int load_discord_token(std::string &out_token, std::string &out_user) {
    int fd = open(VAULT_PATH, O_RDONLY);
    if (fd >= 0) {
        vault_file_hdr hdr;
        if (read(fd, &hdr, sizeof(hdr)) == (ssize_t)sizeof(hdr) &&
            memcmp(hdr.magic, VAULT_MAGIC, 8) == 0 &&
            hdr.ct_len == sizeof(vault_creds)) {
            uint8_t ct_and_tag[sizeof(vault_creds) + 16];
            if (read(fd, ct_and_tag, hdr.ct_len) == (ssize_t)hdr.ct_len) {
                memcpy(ct_and_tag + hdr.ct_len, hdr.tag, 16);
                uint8_t psid[16];
                vault_get_console_id(psid);
                const char *domain = "ps5-discord-ng-vault-v1";
                uint8_t material[64];
                size_t dlen = strlen(domain);
                memcpy(material, domain, dlen);
                memcpy(material + dlen, psid, 16);
                memcpy(material + dlen + 16, hdr.salt, 16);
                uint8_t key[32];
                SHA256(material, dlen + 32, key);

                EVP_AEAD_CTX ctx;
                EVP_AEAD_CTX_zero(&ctx);
                vault_creds creds;
                memset(&creds, 0, sizeof(creds));
                size_t pt_len = 0;
                if (EVP_AEAD_CTX_init(&ctx, EVP_aead_aes_256_gcm(), key, 32, 16, NULL) &&
                    EVP_AEAD_CTX_open(&ctx, (uint8_t *)&creds, &pt_len, sizeof(creds),
                                      hdr.iv, sizeof(hdr.iv),
                                      ct_and_tag, hdr.ct_len + 16, NULL, 0)) {
                    EVP_AEAD_CTX_cleanup(&ctx);
                    close(fd);
                    creds.token[sizeof(creds.token) - 1] = '\0';
                    creds.username[sizeof(creds.username) - 1] = '\0';
                    out_token = creds.token;
                    out_user = creds.username;
                    log_redact_secret(creds.token);
                    log_redact_secret(creds.username);
                    slog("[gw] loaded token from vault.bin\n");
                    return 0;
                }
                EVP_AEAD_CTX_cleanup(&ctx);
            }
        }
        close(fd);
    }

    FILE *f = fopen(TOKEN_FALLBACK_PATH, "rb");
    if (f) {
        char buf[300] = {0};
        if (fgets(buf, sizeof(buf), f)) {
            size_t n = strlen(buf);
            while (n > 0 && (buf[n - 1] == '\r' || buf[n - 1] == '\n' || buf[n - 1] == ' '))
                buf[--n] = '\0';
            if (n > 10) {
                out_token = buf;
                fclose(f);
                log_redact_secret(buf);
                slog("[gw] loaded token from token.txt\n");
                return 0;
            }
        }
        fclose(f);
    }
    return -1;
}

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
}

/* ---- Global coordinator state ---- */
static pthread_mutex_t g_mtx = PTHREAD_MUTEX_INITIALIZER;
static std::atomic<int> g_quit{0};
static pthread_t g_gw_thr;
static int g_gw_thr_started = 0;

static std::string g_token;
static stream_ws_t *g_main_ws = NULL;

static stream_status_t g_st;
static std::string g_session_id;
static std::string g_voice_session_id;

/* ---- Rich Presence game icons ----
 * Discord only shows an image from an outside URL after it is registered
 * through the external-assets endpoint of an application, and the activity must
 * carry that application's ID. The URL points at the icon Worker (icon-worker/),
 * which Discord's media proxy fetches; the console itself only talks to Discord,
 * never to Sony. Leave either define empty to send name-only presence. */
#define DNG_PRESENCE_APP_ID "1578099828519469197"
#define DNG_ICON_BASE       "https://ps5-discord-ng-icons.mcdoogledude.workers.dev"

static std::map<std::string, std::string> g_icon_cache; /* tid -> "mp:external/..." ("" = pending/none) */
static std::atomic<int> g_pres_dirty{0};

struct icon_job { std::string tid, token; };

/* Retail title IDs only: four letters + five digits (PPSA01474, CUSA11826). */
static bool is_title_id(const std::string &tid) {
    if (tid.size() != 9) return false;
    for (size_t i = 0; i < 9; i++) {
        char c = tid[i];
        if (i < 4 ? (c < 'A' || c > 'Z') : (c < '0' || c > '9')) return false;
    }
    return true;
}

static std::string discord_external_asset(const std::string &url, const std::string &token) {
    std::string path = std::string("/api/v9/applications/") + DNG_PRESENCE_APP_ID + "/external-assets";
    std::string hdrs = std::string("Origin: https://discord.com\r\nReferer: https://discord.com/channels/@me\r\n") +
                       dng_ident_rest_headers() +
                       "Authorization: " + token + "\r\nContent-Type: application/json\r\n";
    std::string req = json({{"urls", json::array({url})}}).dump();
    char *body = NULL;
    int st = stream_https_request("discord.com", "POST", path.c_str(), hdrs.c_str(), req.c_str(), &body, 16 * 1024);
    std::string asset;
    if (st == 200 && body) {
        json j = json::parse(body, nullptr, false);
        if (j.is_array() && !j.empty() && j[0].contains("external_asset_path") &&
            j[0]["external_asset_path"].is_string())
            asset = "mp:" + j[0]["external_asset_path"].get<std::string>();
    } else {
        slog("[presence] Discord external-assets failed (HTTP %d)\n", st);
    }
    free(body);
    return asset;
}

static void *icon_thread(void *arg) {
    icon_job *job = (icon_job *)arg;
    std::string url = std::string(DNG_ICON_BASE) + "/icon/" + job->tid + ".png";
    std::string asset = discord_external_asset(url, job->token);
    if (!asset.empty()) {
        pthread_mutex_lock(&g_mtx);
        g_icon_cache[job->tid] = asset;
        pthread_mutex_unlock(&g_mtx);
        g_pres_dirty.store(1);
        slog("[presence] game icon ready for %s\n", job->tid.c_str());
    }
    delete job;
    return NULL;
}

/* Returns the cached asset for tid, starting a background lookup on first use. */
static std::string presence_icon(const std::string &tid) {
    if (!DNG_PRESENCE_APP_ID[0] || !DNG_ICON_BASE[0] || !is_title_id(tid)) return "";
    pthread_mutex_lock(&g_mtx);
    auto it = g_icon_cache.find(tid);
    std::string asset = it != g_icon_cache.end() ? it->second : "";
    bool start = it == g_icon_cache.end();
    if (start) g_icon_cache[tid] = "";
    std::string token = g_token;
    pthread_mutex_unlock(&g_mtx);
    if (start) {
        pthread_t th;
        icon_job *job = new icon_job{tid, token};
        if (pthread_create(&th, NULL, icon_thread, job) == 0) pthread_detach(th);
        else delete job;
    }
    return asset;
}

/* Stream start request & server-update handshake */
static int g_want_stream = 0;
static int g_stream_retry_cnt = 0;
/* Earliest time the next STREAM_CREATE may go out (retry backoff, or a pause
 * after deleting a stream Discord still holds for us). */
static uint64_t g_stream_not_before_ms = 0;
/* Last stream we deleted: Discord echoes it back as a STREAM_CREATE without an
 * RTC server, which must not trigger another delete. */
static std::string g_last_deleted_key;
static uint64_t g_last_deleted_ms = 0;
static int g_want_stop = 0;
static int g_waiting_voice_claim = 0;
static int g_use_bridge = 0;
static uint64_t g_connect_start_ms = 0;
static uint64_t g_connect_timeout_ms = 0; /* when a start last gave up after 15 s */
static int g_timeout_retried = 0; /* this start already deleted a leftover stream and retried */
static stream_avcap_cfg_t g_req_cfg = { 1280, 720, 30, 5000000, 128000, 0 };

/* ---- SceDiscordDaemon (libdiscord.sprx) bridge cave layout ---- */
struct dd_bridge_ctx {
    uint64_t magic;              /* 0x00: "DSCNGDD1" */
    uint64_t ld_base;            /* 0x08 */
    uint64_t orig_gw_send;       /* 0x10 */
    uint64_t orig_ws_poll;       /* 0x18 */
    uint64_t fn_ws_send_text;    /* 0x20 */
    uint64_t fn_json_get;        /* 0x28 */
    uint64_t fn_json_as_str;     /* 0x30 */
    uint64_t fn_free_sized;      /* 0x38 */
    uint64_t gw_ws;              /* 0x40 */
    uint64_t cnt_gw_send;        /* 0x48 */
    uint64_t cnt_ws_poll;        /* 0x50 */
    uint64_t cnt_cmd_sent;       /* 0x58 */
    uint32_t sc_seq;             /* 0x60 */
    uint32_t ssu_seq;            /* 0x64 */
    uint32_t cmd_ready;          /* 0x68 */
    uint32_t cmd_len;            /* 0x6c */
    uint64_t last_poll_ws;       /* 0x70 */
    uint64_t last_poll_state;    /* 0x78 */
    char cmd_json[512];          /* 0x80 */
    char sc_stream_key[128];     /* 0x280 */
    char sc_rtc_server_id[32];   /* 0x300 */
    char sc_rtc_channel_id[32];  /* 0x320 */
    char ssu_stream_key[128];    /* 0x340 */
    char ssu_endpoint[128];      /* 0x3c0 */
    char ssu_token[128];         /* 0x440 */
};

static int g_dd_pid = 0;
static uint64_t g_dd_cave = 0;
static uint32_t g_dd_last_sc_seq = 0;
static uint32_t g_dd_last_ssu_seq = 0;

static int bridge_read(dd_bridge_ctx *out) {
    if (g_dd_pid <= 0 || g_dd_cave == 0) return -1;
    if (mdbg_copyout(g_dd_pid, (intptr_t)g_dd_cave, out, sizeof(*out)) != 0) return -1;
    if (memcmp(&out->magic, "DSCNGDD1", 8) != 0) return -1;
    return 0;
}

static int bridge_is_ready(void) {
    dd_bridge_ctx ctx;
    if (bridge_read(&ctx) != 0) return 0;
    return (ctx.gw_ws != 0);
}

static int bridge_send_json(const json &j) {
    if (g_dd_pid <= 0 || g_dd_cave == 0) return -1;
    std::string s = j.dump();
    if (s.size() == 0 || s.size() >= 511) return -1;

    /* Wait briefly if previous command is still queued */
    for (int i = 0; i < 40; i++) {
        uint32_t ready = 0;
        if (mdbg_copyout(g_dd_pid, (intptr_t)(g_dd_cave + offsetof(dd_bridge_ctx, cmd_ready)),
                         &ready, sizeof(ready)) != 0) return -1;
        if (ready == 0) break;
        usleep(10000);
    }

    /* Write cmd_json first, then {cmd_ready=1, cmd_len=len} in one brief PT_IO write */
    struct {
        uint32_t ready;
        uint32_t len;
        uint64_t reserved[2];
        char json[512];
    } pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.ready = 1;
    pkt.len = (uint32_t)s.size();
    memcpy(pkt.json, s.data(), s.size());

    if (ps5_bridge_write(g_dd_pid, (uintptr_t)(g_dd_cave + offsetof(dd_bridge_ctx, cmd_ready)),
                         &pkt, sizeof(pkt)) != 0) {
        return -1;
    }
    return 0;
}

static std::string g_stream_key;
static std::string g_rtc_server_id;
static std::string g_rtc_channel_id;
static std::string g_stream_endpoint;
static std::string g_stream_token;
static int g_have_stream_create = 0;
static int g_have_stream_server = 0;

/* Active stream session */
static pthread_t g_stream_thr;
static int g_stream_thr_running = 0;
static std::atomic<int> g_stream_stop{0};
static std::atomic<int> g_stream_force_kf{0};
static std::atomic<int> g_no_game{0}; /* presence: no game in the foreground */
static std::atomic<int> g_want_paused{-1}; /* -1 = no change, 0 = resume, 1 = pause */
static std::atomic<int> g_home_stream{0}; /* user setting: stream the Home screen */
static std::atomic<uint32_t> g_game_app{0};    /* app id of the running game, 0 = none */
static std::atomic<uint32_t> g_focused_app{0}; /* app id with focus, 0 = unknown */
static std::atomic<int> g_user_away{0};       /* PS5 user logged out (rest mode) */
static std::atomic<uint32_t> g_ctrl_app{0};    /* app id with controller focus, 0 = unknown */

/* Capture the whole screen only when the system UI is in front: on Home (no
 * game, or the game in the background) and while the Control Center has the
 * controller. Otherwise the game-only source keeps notifications out. */
static int want_full_screen(void) {
    if (!g_home_stream.load()) return 0;
    if (g_no_game.load()) return 1;
    uint32_t game = g_game_app.load();
    if (!game) return 0;
    uint32_t focus = g_focused_app.load(), ctrl = g_ctrl_app.load();
    return (focus != 0 && focus != game) || (ctrl != 0 && ctrl != game);
}

/* ---- Stream Media Pump Context ---- */
struct media_ctx {
    stream_avcap_t *cap;
    stream_dave_t  *dave;
    stream_rtp_t   *rtp;
    uint32_t video_ssrc;
    uint32_t audio_ssrc;
    std::atomic<int> stop{0};
    std::atomic<int> video_dead{0};
    std::atomic<int> start_paused{0};
    /* cap was opened with stream_avcap_cfg_t.full_screen; flipped live on the
     * 1440p/4K source, which always captures the whole screen */
    std::atomic<int> full_screen{0};
    /* Video packets sent / NACKed at least once, added by the video pump and
     * taken by the session thread for the automatic bitrate (abr_step). */
    std::atomic<uint32_t> loss_sent{0};
    std::atomic<uint32_t> loss_lost{0};
    /* RTP clock origin for the whole live, set before the first pumps start. The
     * pumps restart on every capture reopen (bitrate step, game closed, Home
     * switch); timestamps restarting at 0 each time jumped back by minutes and the
     * viewer's jitter buffer had to reset (a longer hitch than the reopen). */
    std::atomic<uint64_t> rtp_base_ms{0};
    std::atomic<uint32_t> audio_ts_next{0}; /* audio RTP timestamp after the last packet */
    std::atomic<int> audio_ts_valid{0};
};

/* PLI/FIR answered at most this often: a viewer repeats its request until a
 * keyframe arrives, and a 4K one (up to ~135 KB measured) plus the round trip
 * can take longer than a repeat, so each repeat queued another one behind it. */
#define KF_REQ_MIN_MS 500u

/* ---- Automatic bitrate ----
 * The capture runs at a fixed bitrate. When the link can't carry it (the
 * uploader's or a viewer's), packets are lost faster than RTX can repair them
 * and the viewer sees freezes. Measure the share of video packets the receiver
 * NACKs over 5 s windows, step down when it stays high and step back up slowly
 * after a long clean stretch. Avcap2 has no live bitrate call that we know of,
 * so a step reopens the capture (a short cut), hence the long hold times. */
#define ABR_WINDOW_MS       5000u
#define ABR_MIN_PKTS        300u    /* fewer packets in a window: paused or Home, skip */
#define ABR_HIGH_PERMILLE   80u     /* 8 %: two windows in a row step down */
#define ABR_SEVERE_PERMILLE 250u    /* 25 %: one window steps down */
#define ABR_CLEAN_PERMILLE  10u     /* 1 %: counts toward a step up */
#define ABR_DOWN_HOLD_MS    10000u  /* between two steps down */
#define ABR_UP_AFTER_MS     600000u /* clean time, and time since any step, before a step up */
#define ABR_DAVE_QUIET_MS   10000u  /* after a DAVE epoch/transition (a viewer (re)joining) */
#define ABR_UP_FAILED_MS    900000u /* a step up undone within 15 min ... */
#define ABR_CEILING_S       3600u   /* ... caps steps up below it for an hour */
#define ABR_FLOOR_BPS       2000000u
#define ABR_STATE_PATH      "/data/discord-ng/auto-bitrate.txt"
#define ABR_STATE_MAX_AGE_S (14u * 86400u)

struct abr_state {
    int enabled;
    uint32_t max_bps, cur_bps, floor_bps;
    uint32_t ceiling_bps;
    uint64_t ceiling_until_s; /* wall clock (time()), so it carries over to the next live */
    uint64_t win_start, last_change, last_up, clean_ms;
    uint64_t quiet_until; /* windows ending before this are not judged */
    unsigned high_windows;
};

/* Kept between lives: where the last one settled. Starting every live at the
 * preset's maximum lost ~40 % of the packets for the first 30-40 s on a link
 * that carries ~10 Mbit/s, then cost two capture reopens to get back down. */
static void abr_save(const abr_state *a) {
    FILE *f = fopen(ABR_STATE_PATH, "w");
    if (!f) return;
    fprintf(f, "%u %u %u %llu %llu\n", a->max_bps, a->cur_bps, a->ceiling_bps,
            (unsigned long long)a->ceiling_until_s, (unsigned long long)time(NULL));
    fclose(f);
}

static void abr_load(abr_state *a) {
    FILE *f = fopen(ABR_STATE_PATH, "r");
    if (!f) return;
    unsigned max_bps = 0, cur_bps = 0, ceiling_bps = 0;
    unsigned long long ceiling_until_s = 0, saved_s = 0;
    int n = fscanf(f, "%u %u %u %llu %llu", &max_bps, &cur_bps, &ceiling_bps,
                   &ceiling_until_s, &saved_s);
    fclose(f);
    uint64_t now_s = (uint64_t)time(NULL);
    /* Same preset only, and not from weeks ago (another network, another viewer). */
    if (n != 5 || max_bps != a->max_bps || saved_s > now_s || now_s - saved_s > ABR_STATE_MAX_AGE_S)
        return;
    if (cur_bps >= a->floor_bps && cur_bps < a->max_bps) a->cur_bps = cur_bps;
    if (ceiling_until_s > now_s && ceiling_bps > 0) {
        a->ceiling_bps = ceiling_bps;
        a->ceiling_until_s = ceiling_until_s;
    }
}

static void abr_init(abr_state *a, uint32_t bps, uint64_t now) {
    a->enabled = access("/data/discord-ng/no-auto-bitrate", F_OK) != 0;
    a->max_bps = a->cur_bps = bps;
    a->floor_bps = bps / 5 > ABR_FLOOR_BPS ? bps / 5 : ABR_FLOOR_BPS;
    if (a->floor_bps > bps) a->floor_bps = bps;
    a->ceiling_bps = 0;
    a->ceiling_until_s = 0;
    a->win_start = a->last_change = now;
    a->last_up = 0;
    a->clean_ms = 0;
    a->quiet_until = 0;
    a->high_windows = 0;
    if (a->enabled) abr_load(a);
}

/* One 5 s window of sent/lost packets. Returns the new bitrate, or 0 to keep it. */
static uint32_t abr_step(abr_state *a, uint32_t sent, uint32_t lost, uint64_t now) {
    if (!a->enabled || sent < ABR_MIN_PKTS) {
        a->high_windows = 0;
        return 0;
    }
    /* A viewer (re)joining resets the DAVE group: its catch-up NACKs and keyframe
     * requests say nothing about the link, and the console logs showed each of
     * those bursts stepping the bitrate down (then up again minutes later). */
    if (now < a->quiet_until) return 0;
    uint32_t permille = (uint32_t)((uint64_t)lost * 1000u / sent);
    int severe = permille >= ABR_SEVERE_PERMILLE;
    if (permille >= ABR_HIGH_PERMILLE) a->high_windows++;
    else a->high_windows = 0;
    /* A quiet scene (menu, static view) sends a fraction of the bitrate: no loss
     * there says nothing about whether the link carries more, so such a window
     * neither counts toward a step up nor resets the clean time. ~1200 B packets. */
    uint64_t expected = (uint64_t)a->cur_bps / 8u * (ABR_WINDOW_MS / 1000u) / 1200u;
    if (permille > ABR_CLEAN_PERMILLE) a->clean_ms = 0;
    else if ((uint64_t)sent * 2u >= expected) a->clean_ms += ABR_WINDOW_MS;

    if ((severe || a->high_windows >= 2) && now - a->last_change >= ABR_DOWN_HOLD_MS) {
        uint32_t next = (uint32_t)((uint64_t)a->cur_bps * 7u / 10u);
        if (next < a->floor_bps) next = a->floor_bps;
        if (next >= a->cur_bps) return 0;
        if (a->last_up && now - a->last_up < ABR_UP_FAILED_MS) {
            a->ceiling_bps = a->cur_bps;
            a->ceiling_until_s = (uint64_t)time(NULL) + ABR_CEILING_S;
        }
        a->high_windows = 0;
        a->clean_ms = 0;
        a->last_change = now;
        a->cur_bps = next;
        abr_save(a);
        return next;
    }
    if (a->clean_ms >= ABR_UP_AFTER_MS && a->cur_bps < a->max_bps &&
        now - a->last_change >= ABR_UP_AFTER_MS) {
        uint32_t cap = a->max_bps;
        if ((uint64_t)time(NULL) < a->ceiling_until_s)
            cap = (uint32_t)((uint64_t)a->ceiling_bps * 9u / 10u);
        uint32_t next = (uint32_t)((uint64_t)a->cur_bps * 5u / 4u);
        if (next > cap) next = cap;
        if (next <= a->cur_bps + a->cur_bps / 20u) return 0; /* less than 5 %: not worth a cut */
        a->clean_ms = 0;
        a->last_change = a->last_up = now;
        a->cur_bps = next;
        abr_save(a);
        return next;
    }
    return 0;
}

static void *video_pump_thread(void *arg) {
    media_ctx *m = (media_ctx *)arg;
    const size_t raw_cap = 0x300000;
    const size_t enc_cap = 0x308000;
    uint8_t *raw = (uint8_t *)malloc(raw_cap);
    uint8_t *enc = (uint8_t *)malloc(enc_cap);
    if (!raw || !enc) {
        free(raw); free(enc);
        return NULL;
    }

    uint64_t t0_ms = now_ms();
    uint64_t rtp_base_ms = m->rtp_base_ms.load();
    if (!rtp_base_ms) rtp_base_ms = t0_ms;
    uint64_t stat_t = t0_ms;
    uint64_t stat_bytes = 0;
    uint32_t stat_frames = 0;
    /* 30 s summary, so a log shows whether video leaves the console and
     * whether the viewer asks for keyframes. */
    uint64_t sum_t = t0_ms, sum_bytes = 0, sum_kf_bytes = 0, sum_max_frame = 0;
    uint32_t sum_frames = 0, sum_kf = 0, sum_enc_fail = 0, sum_kf_req = 0, sum_send_fail = 0;
    uint32_t sum_kf_merged = 0;
    uint64_t last_kf_req_ms = 0;
    int last_enc_rc = 0, last_send_errno = 0;
    pthread_mutex_lock(&g_mtx);
    uint64_t sum_audio0 = g_st.audio_packets;
    pthread_mutex_unlock(&g_mtx);
    uint64_t privacy_since = 0;
    uint64_t loss_t = t0_ms;
    int paused_sent = m->start_paused.exchange(0);

    slog("[video] pump started\n");
    while (!m->stop.load() && !g_stream_stop.load()) {
        if (g_stream_force_kf.exchange(0)) {
            stream_avcap_request_keyframe(m->cap);
            last_kf_req_ms = now_ms();
        }
        uint64_t t_sum = now_ms();
        if (t_sum - loss_t >= 1000) {
            uint32_t sent = 0, lost = 0;
            stream_rtp_take_loss(m->rtp, &sent, &lost);
            m->loss_sent.fetch_add(sent);
            m->loss_lost.fetch_add(lost);
            loss_t = t_sum;
        }
        if (t_sum - sum_t >= 30000) {
            pthread_mutex_lock(&g_mtx);
            uint64_t audio_pkts = g_st.audio_packets;
            pthread_mutex_unlock(&g_mtx);
            slog("[video] last %llus: %u frames (%u key, %llu KB), %u encrypt failures (last rc %d), "
                 "%u send failures (last errno %d), %u keyframe requests (+%u merged); audio %llu packets; "
                 "keyframe avg %llu KB, largest frame %llu KB\n",
                 (unsigned long long)((t_sum - sum_t) / 1000), sum_frames, sum_kf,
                 (unsigned long long)(sum_bytes / 1024), sum_enc_fail, last_enc_rc,
                 sum_send_fail, last_send_errno, sum_kf_req, sum_kf_merged,
                 (unsigned long long)(audio_pkts - sum_audio0),
                 (unsigned long long)(sum_kf ? sum_kf_bytes / sum_kf / 1024 : 0),
                 (unsigned long long)(sum_max_frame / 1024));
            stream_rtp_stats_t rs;
            stream_rtp_take_stats(m->rtp, &rs);
            slog("[video] rtp %llus: %u pkts (%u err, errno %d), rtcp %u (%u bad), "
                 "nack %u -> rtx %u (miss %u, throttled %u)\n",
                 (unsigned long long)((t_sum - sum_t) / 1000), rs.video_pkts,
                 rs.send_err, rs.last_errno, rs.rtcp_rx, rs.rtcp_decrypt_err,
                 rs.nack_rx, rs.rtx_tx, rs.rtx_miss, rs.rtx_throttled);
            stream_avcap_log_recording_room("live");
            sum_t = t_sum;
            sum_audio0 = audio_pkts;
            sum_bytes = sum_kf_bytes = sum_max_frame = 0;
            sum_frames = sum_kf = sum_enc_fail = sum_kf_req = sum_send_fail = sum_kf_merged = 0;
            last_enc_rc = last_send_errno = 0;
        }

        int is_kf = 0;
        uint64_t pts_us = 0;
        int n = stream_avcap_read_video(m->cap, raw, raw_cap, &is_kf, &pts_us);
        /* The game-only source encodes the Home screen as black frames instead of
         * the privacy code, so drop frames and pause while presence sees no game. */
        int no_game = (n > 0 && g_no_game.load() && !m->full_screen);
        if (no_game) n = 0;
        if (n == 0) {
            /* Privacy-guarded / PS5 Home screen (0x8195000e): auto-pause after 500ms */
            uint64_t t_now = now_ms();
            if (privacy_since == 0) privacy_since = t_now;
            if (!paused_sent && (t_now - privacy_since >= 500)) {
                paused_sent = 1;
                g_want_paused.store(1);
                pthread_mutex_lock(&g_mtx);
                g_st.paused = 1;
                g_st.live_fps = 0;
                g_st.live_video_kbps = 0;
                pthread_mutex_unlock(&g_mtx);
                slog("[video] Home/privacy screen -> OP 22 STREAM_SET_PAUSED (paused=true)\n");
            }
            if (!no_game) usleep(33000);
            continue;
        }
        if (n < 0) {
            slog("[video] ReadVideo ended (%#x) — pausing stream until a game resumes\n", n);
            m->video_dead.store(1);
            break;
        }

        privacy_since = 0;
        if (paused_sent) {
            paused_sent = 0;
            g_want_paused.store(0);
            pthread_mutex_lock(&g_mtx);
            g_st.paused = 0;
            pthread_mutex_unlock(&g_mtx);
            stream_avcap_request_keyframe(m->cap);
            last_kf_req_ms = now_ms();
            slog("[video] Game resumed -> OP 22 STREAM_SET_PAUSED (paused=false) + keyframe\n");
        }

        size_t out_len = 0;
        int drc = stream_dave_encrypt(m->dave, 1, m->video_ssrc,
                                      raw, (size_t)n, enc, enc_cap, &out_len);
        if (drc != 0 || out_len == 0) {
            sum_enc_fail++;
            last_enc_rc = drc;
            continue;
        }

        uint64_t t_now = now_ms();
        uint32_t rtp_ts = (uint32_t)((t_now - rtp_base_ms) * 90ULL);
        if (stream_rtp_send_h264(m->rtp, enc, out_len, rtp_ts) < 0) {
            sum_send_fail++;
            last_send_errno = errno;
        }

        if (stream_rtp_poll_rtcp(m->rtp)) {
            uint64_t t_kf = now_ms();
            if (last_kf_req_ms && t_kf - last_kf_req_ms < KF_REQ_MIN_MS) {
                sum_kf_merged++; /* the keyframe asked for just before is still on its way */
            } else {
                if (sum_kf_req++ == 0) slog("[video] RTCP PLI/FIR -> RequestKeyFrame\n");
                stream_avcap_request_keyframe(m->cap);
                last_kf_req_ms = t_kf;
            }
        }

        stat_bytes += out_len;
        stat_frames++;
        sum_bytes += out_len;
        sum_frames++;
        if (is_kf) {
            sum_kf++;
            sum_kf_bytes += out_len;
        }
        if (out_len > sum_max_frame) sum_max_frame = out_len;

        pthread_mutex_lock(&g_mtx);
        g_st.video_frames++;
        if (is_kf) g_st.video_keyframes++;
        g_st.video_bytes += out_len;
        g_st.dave_version = stream_dave_active_version(m->dave);
        if (t_now - stat_t >= 1000) {
            uint64_t dt = t_now - stat_t;
            g_st.live_video_kbps = (uint32_t)((stat_bytes * 8ULL) / dt);
            g_st.live_fps = (uint32_t)((stat_frames * 1000ULL) / dt);
            stat_t = t_now;
            stat_bytes = 0;
            stat_frames = 0;
        }
        pthread_mutex_unlock(&g_mtx);
    }

    slog("[video] pump stopped\n");
    free(raw);
    free(enc);
    return NULL;
}

static void *audio_pump_thread(void *arg) {
    media_ctx *m = (media_ctx *)arg;
    uint8_t opus[1276];
    uint8_t enc[1500];
    /* Opus RTP runs at 48 kHz. Carry on from the live's clock origin, and never
     * behind the last packet sent before a reopen. */
    uint64_t rtp_base_ms = m->rtp_base_ms.load();
    uint32_t rtp_ts = rtp_base_ms ? (uint32_t)((now_ms() - rtp_base_ms) * 48ULL) : 0;
    if (m->audio_ts_valid.load()) {
        uint32_t next = m->audio_ts_next.load();
        if ((int32_t)(next - rtp_ts) > 0) rtp_ts = next;
    }

    slog("[audio] pump started\n");
    while (!m->stop.load() && !g_stream_stop.load()) {
        if (!stream_avcap_ensure_audio(m->cap)) {
            /* No game yet (Home screen): retry every 2 s until one starts */
            for (int i = 0; i < 20 && !m->stop.load() && !g_stream_stop.load(); i++) usleep(100000);
            continue;
        }
        int n = stream_avcap_read_audio_opus(m->cap, opus, sizeof(opus));
        if (n < 0) {
            slog("[audio] ReadAudio/Opus ended (%d)\n", n);
            break;
        }
        if (n == 0) continue;

        size_t out_len = 0;
        int drc = stream_dave_encrypt(m->dave, 0, m->audio_ssrc,
                                      opus, (size_t)n, enc, sizeof(enc), &out_len);
        if (drc == 0 && out_len > 0) {
            stream_rtp_send_opus(m->rtp, enc, out_len, rtp_ts);
            pthread_mutex_lock(&g_mtx);
            g_st.audio_packets++;
            g_st.audio_bytes += out_len;
            pthread_mutex_unlock(&g_mtx);
        }
        rtp_ts += 960;
        m->audio_ts_next.store(rtp_ts);
        m->audio_ts_valid.store(1);
    }

    slog("[audio] pump stopped\n");
    return NULL;
}

static void ws_send_json(stream_ws_t *ws, const json &j) {
    if (!ws) return;
    std::string s = j.dump();
    stream_ws_send_text(ws, s.c_str(), s.size());
}

static void ws_send_dave_bin(stream_ws_t *ws, uint8_t op, const uint8_t *payload, size_t len) {
    if (!ws) return;
    std::vector<uint8_t> buf(1 + len);
    buf[0] = op;
    if (len > 0 && payload) memcpy(buf.data() + 1, payload, len);
    stream_ws_send_binary(ws, buf.data(), buf.size());
}

/* ---- Stream Voice Gateway v8 Session Thread ---- */
static void *stream_session_thread(void *arg) {
    (void)arg;
    std::string endpoint, token, server_id, channel_id, self_uid, sess_id;
    stream_avcap_cfg_t cfg;

    pthread_mutex_lock(&g_mtx);
    endpoint   = g_stream_endpoint;
    token      = g_stream_token;
    server_id  = g_rtc_server_id;
    channel_id = g_rtc_channel_id;
    self_uid   = g_st.user_id;
    sess_id    = g_use_bridge ? g_voice_session_id : g_session_id;
    cfg        = g_req_cfg;
    pthread_mutex_unlock(&g_mtx);

    /* Discord's STREAM_SERVER_UPDATE endpoint is host[:port][/path]. The path is
     * part of the stream server URL, so keep it: dropping it makes the server
     * answer 404 and the live never starts. */
    std::string host = endpoint;
    uint16_t port = 443;
    std::string path = "/";
    auto slash = host.find('/');
    std::string authority = host.substr(0, slash);
    if (slash != std::string::npos) path = host.substr(slash);
    auto colon = authority.rfind(':');
    if (colon != std::string::npos) {
        port = (uint16_t)atoi(authority.c_str() + colon + 1);
        host = authority.substr(0, colon);
    } else {
        host = authority;
    }
    if (path.empty() || path.back() != '/') path += '/';
    path += "?v=8";

    slog("[stream] connecting to wss://%s:%u%s (server_id=%s chan=%s)\n",
         host.c_str(), (unsigned)port, path.c_str(), server_id.c_str(), channel_id.c_str());

    stream_ws_t *vws = stream_ws_connect(host.c_str(), port, path.c_str());
    if (!vws) {
        pthread_mutex_lock(&g_mtx);
        g_st.state = STREAM_STATE_ERROR;
        snprintf(g_st.last_error, sizeof(g_st.last_error), "Stream Voice WS connect failed");
        g_stream_thr_running = 0;
        pthread_mutex_unlock(&g_mtx);
        return NULL;
    }

    stream_dave_t *dave = stream_dave_create();
    stream_rtp_t *rtp = NULL;
    stream_avcap_t *cap = NULL;
    media_ctx mctx;
    pthread_t v_thr = 0, a_thr = 0;
    int pumps_started = 0;
    int cap_paused_for_game = 0;
    uint64_t next_reopen_ms = 0;
    abr_state abr;
    int abr_ready = 0;
    int abr_reopen = 0; /* the pending reopen is a bitrate step: the stream never paused */

    uint32_t audio_ssrc = 0, video_ssrc = 0, rtx_ssrc = 0;
    uint64_t hb_interval = 15000;
    uint64_t last_hb = now_ms();
    int64_t seq_ack = -1;

    uint64_t dave_group_id = 0;
    if (!channel_id.empty()) {
        dave_group_id = strtoull(channel_id.c_str(), NULL, 10);
    } else if (!server_id.empty()) {
        dave_group_id = strtoull(server_id.c_str(), NULL, 10) - 1ULL;
    }

    /* Send Voice OP 0 IDENTIFY */
    json ident = {
        {"op", 0},
        {"d", {
            {"server_id", server_id},
            {"user_id", self_uid},
            {"session_id", sess_id},
            {"token", token},
            {"video", true},
            {"streams", json::array({
                {{"type", "video"}, {"rid", "100"}, {"quality", 100}}
            })},
            {"max_dave_protocol_version", 1}
        }}
    };
    ws_send_json(vws, ident);

    uint16_t ws_close_code = 0;
    int voice_ws_dropped = 0;
    uint64_t live_start_ms = 0;
    while (!g_stream_stop.load() && !g_quit.load()) {
        if (pumps_started && live_start_ms == 0) live_start_ms = now_ms();
        uint64_t t = now_ms();
        if (hb_interval > 0 && t - last_hb >= hb_interval) {
            json hb = {
                {"op", 3},
                {"d", {{"t", (uint64_t)time(NULL) * 1000ULL}, {"seq_ack", seq_ack}}}
            };
            ws_send_json(vws, hb);
            last_hb = t;
        }

        /* Handle game closed (ReadVideo 0x81950009): pause on Discord & poll for next game */
        if (pumps_started && mctx.video_dead.load()) {
            mctx.stop.store(1);
            if (v_thr) { pthread_join(v_thr, NULL); v_thr = 0; }
            if (a_thr) { pthread_join(a_thr, NULL); a_thr = 0; }
            if (cap) { stream_avcap_close(cap); cap = NULL; }
            pumps_started = 0;
            cap_paused_for_game = 1;
            next_reopen_ms = t + 1500;
            int already_paused = 0;
            pthread_mutex_lock(&g_mtx);
            already_paused = g_st.paused;
            g_st.paused = 1;
            g_st.live_fps = 0;
            g_st.live_video_kbps = 0;
            pthread_mutex_unlock(&g_mtx);
            if (!already_paused) {
                g_want_paused.store(1);
                slog("[stream] Game closed -> OP 22 STREAM_SET_PAUSED (paused=true), waiting for game\n");
            }
        } else if (pumps_started && mctx.full_screen.load() != want_full_screen() && cfg.height >= 1440) {
            /* The 1440p/4K (Remote Play) source always captures the whole screen, Home
             * included; the pump only drops frames while no game runs unless Home
             * streaming is on. Flip that instead of reopening the capture, which costs
             * a cut, the PS5 capture notification and a new resource request. */
            int fs = want_full_screen();
            mctx.full_screen.store(fs);
            slog("[stream] %s Home frames on the 1440p/4K source (no reopen)\n", fs ? "keeping" : "dropping");
        } else if (pumps_started && mctx.full_screen.load() != want_full_screen()) {
            /* Entered or left Home with Home streaming on: reopen on the other source. */
            mctx.stop.store(1);
            if (v_thr) { pthread_join(v_thr, NULL); v_thr = 0; }
            if (a_thr) { pthread_join(a_thr, NULL); a_thr = 0; }
            if (cap) { stream_avcap_close(cap); cap = NULL; }
            pumps_started = 0;
            cap_paused_for_game = 1;
            next_reopen_ms = t;
            slog("[stream] switching capture to %s source\n", want_full_screen() ? "full-screen (Home)" : "game-only");
        } else if (pumps_started && abr_ready && t - abr.win_start >= ABR_WINDOW_MS) {
            uint32_t sent = mctx.loss_sent.exchange(0), lost = mctx.loss_lost.exchange(0);
            abr.win_start = t;
            uint32_t prev = abr.cur_bps;
            uint32_t next = abr_step(&abr, sent, lost, t);
            if (next) {
                slog("[abr] %u of %u video packets NACKed in %u s (%u.%u%%) -> bitrate %u -> %u bps, reopening capture\n",
                     lost, sent, ABR_WINDOW_MS / 1000u,
                     (unsigned)((uint64_t)lost * 100u / sent), (unsigned)((uint64_t)lost * 1000u / sent % 10u),
                     prev, next);
                mctx.stop.store(1);
                if (v_thr) { pthread_join(v_thr, NULL); v_thr = 0; }
                if (a_thr) { pthread_join(a_thr, NULL); a_thr = 0; }
                if (cap) { stream_avcap_close(cap); cap = NULL; }
                pumps_started = 0;
                cap_paused_for_game = 1;
                next_reopen_ms = t;
                abr_reopen = 1;
                cfg.bitrate = next;
                pthread_mutex_lock(&g_mtx);
                g_st.bitrate = next;
                pthread_mutex_unlock(&g_mtx);
            }
        }
        if (!pumps_started && cap_paused_for_game && t >= next_reopen_ms) {
            next_reopen_ms = t + 1500;
            cfg.full_screen = (uint32_t)want_full_screen();
            cap = stream_avcap_open(&cfg);
            if (cap) {
                mctx.cap = cap;
                mctx.full_screen = (int)cfg.full_screen;
                mctx.stop.store(0);
                mctx.video_dead.store(0);
                /* Startup keyframes and a fresh RTX ring: don't judge the link on them. */
                mctx.loss_sent.store(0);
                mctx.loss_lost.store(0);
                abr.win_start = t;
                /* Keep stream paused until video_pump_thread receives the first real frame.
                 * Not after a bitrate step: the stream never paused, and an extra
                 * STREAM_SET_PAUSED(false) every step is noise for the viewers. */
                mctx.start_paused.store(abr_reopen ? 0 : 1);
                abr_reopen = 0;
                pthread_create(&v_thr, NULL, video_pump_thread, &mctx);
                pthread_create(&a_thr, NULL, audio_pump_thread, &mctx);
                pumps_started = 1;
                cap_paused_for_game = 0;
            }
        }

        uint8_t op_ws = 0;
        uint8_t *buf = NULL;
        size_t len = 0;
        uint16_t close_code = 0;
        int rr = stream_ws_recv(vws, 100, &op_ws, &buf, &len, &close_code);
        if (rr < 0) {
            slog("[stream] Voice WS closed (code=%u)\n", (unsigned)close_code);
            ws_close_code = close_code;
            voice_ws_dropped = 1;
            break;
        }
        if (rr == 0) continue;

        if (op_ws == WS_OP_BINARY && len >= 3) {
            uint16_t seq = (uint16_t)(((uint16_t)buf[0] << 8) | buf[1]);
            uint8_t vop = buf[2];
            const uint8_t *payload = buf + 3;
            size_t plen = len - 3;
            seq_ack = (int64_t)seq;
            abr.quiet_until = t + ABR_DAVE_QUIET_MS; /* binary ops are all DAVE MLS traffic */

            if (vop == 25) {
                stream_dave_on_external_sender(dave, payload, plen);
            } else if (vop == 27) {
                uint8_t *cw = NULL;
                size_t cw_len = 0;
                stream_dave_on_proposals(dave, payload, plen, &cw, &cw_len);
                if (cw && cw_len > 0) {
                    ws_send_dave_bin(vws, 28, cw, cw_len);
                    free(cw);
                }
            } else if (vop == 29 || vop == 30) {
                uint16_t tid = 0;
                int send_ready = 0, invalid = 0;
                if (vop == 29) stream_dave_on_commit(dave, payload, plen, &tid, &send_ready, &invalid);
                else           stream_dave_on_welcome(dave, payload, plen, &tid, &send_ready, &invalid);
                if (invalid) {
                    ws_send_json(vws, {{"op", 31}, {"d", {{"transition_id", tid}}}});
                    uint8_t *kp = NULL; size_t kp_len = 0;
                    stream_dave_init(dave, 1, dave_group_id, self_uid.c_str(),
                                     video_ssrc, audio_ssrc, &kp, &kp_len);
                    if (kp && kp_len > 0) { ws_send_dave_bin(vws, 26, kp, kp_len); free(kp); }
                } else if (send_ready) {
                    ws_send_json(vws, {{"op", 23}, {"d", {{"transition_id", tid}}}});
                } else if (tid == 0) {
                    g_stream_force_kf.store(1);
                }
            }
        } else if (op_ws == WS_OP_TEXT) {
            json msg = json::parse((const char *)buf, (const char *)buf + len, nullptr, false);
            if (!msg.is_discarded() && msg.contains("op")) {
                int vop = msg["op"].get<int>();
                if (msg.contains("seq") && msg["seq"].is_number_integer()) {
                    seq_ack = msg["seq"].get<int64_t>();
                }
                const json &d = msg.contains("d") ? msg["d"] : json::object();
                /* A viewer joining (11) or a DAVE transition/epoch (21, 22, 24) */
                if (vop == 11 || vop == 21 || vop == 22 || vop == 24)
                    abr.quiet_until = t + ABR_DAVE_QUIET_MS;

                if (vop == 8) { /* HELLO */
                    if (d.contains("heartbeat_interval"))
                        hb_interval = (uint64_t)d["heartbeat_interval"].get<double>();
                    slog("[stream] Voice HELLO hb=%llu ms\n", (unsigned long long)hb_interval);
                } else if (vop == 2) { /* READY */
                    std::string sfu_ip = d.value("ip", "");
                    uint16_t sfu_port = (uint16_t)d.value("port", 0);
                    audio_ssrc = d.value("ssrc", 0u);
                    if (d.contains("streams") && d["streams"].is_array() && !d["streams"].empty()) {
                        video_ssrc = d["streams"][0].value("ssrc", audio_ssrc + 1);
                        rtx_ssrc   = d["streams"][0].value("rtx_ssrc", video_ssrc + 1);
                    } else {
                        video_ssrc = audio_ssrc + 1;
                        rtx_ssrc   = audio_ssrc + 2;
                    }
                    slog("[stream] Voice READY sfu=%s:%u a_ssrc=%u v_ssrc=%u rtx=%u\n",
                         sfu_ip.c_str(), (unsigned)sfu_port, audio_ssrc, video_ssrc, rtx_ssrc);

                    rtp = stream_rtp_open(sfu_ip.c_str(), sfu_port, video_ssrc, audio_ssrc, rtx_ssrc);
                    char my_ip[64] = {0};
                    uint16_t my_port = 0;
                    if (!rtp || stream_rtp_ip_discovery(rtp, audio_ssrc, my_ip, &my_port) != 0) {
                        pthread_mutex_lock(&g_mtx);
                        g_st.state = STREAM_STATE_ERROR;
                        snprintf(g_st.last_error, sizeof(g_st.last_error), "UDP IP discovery failed");
                        pthread_mutex_unlock(&g_mtx);
                        free(buf);
                        break;
                    }

                    /* OP 1 SELECT_PROTOCOL */
                    json sp = {
                        {"op", 1},
                        {"d", {
                            {"protocol", "udp"},
                            {"data", {
                                {"address", my_ip},
                                {"port", my_port},
                                {"mode", "aead_aes256_gcm_rtpsize"}
                            }},
                            {"codecs", json::array({
                                {{"name", "opus"}, {"type", "audio"}, {"priority", 1000}, {"payload_type", 120}},
                                {{"name", "H264"}, {"type", "video"}, {"priority", 1000}, {"payload_type", 103},
                                 {"rtx_payload_type", 104}, {"encode", true}, {"decode", true}}
                            })}
                        }}
                    };
                    ws_send_json(vws, sp);
                } else if (vop == 4) { /* SESSION_DESCRIPTION */
                    uint16_t dave_ver = (uint16_t)d.value("dave_protocol_version", 0);
                    slog("[stream] SESSION_DESCRIPTION mode=%s dave_v=%u\n",
                         d.value("mode", "?").c_str(), (unsigned)dave_ver);

                    if (d.contains("secret_key") && d["secret_key"].is_array() && d["secret_key"].size() == 32) {
                        uint8_t sk[32];
                        for (int i = 0; i < 32; i++) sk[i] = (uint8_t)d["secret_key"][i].get<int>();
                        stream_rtp_set_key(rtp, sk);
                    }

                    uint8_t *kp = NULL;
                    size_t kp_len = 0;
                    stream_dave_init(dave, dave_ver, dave_group_id, self_uid.c_str(),
                                     video_ssrc, audio_ssrc, &kp, &kp_len);
                    if (kp && kp_len > 0) {
                        ws_send_dave_bin(vws, 26, kp, kp_len);
                        free(kp);
                    }

                    /* OP 5 SPEAKING (SOUNDSHARE = 2) */
                    ws_send_json(vws, {
                        {"op", 5},
                        {"d", {{"speaking", 2}, {"delay", 0}, {"ssrc", audio_ssrc}}}
                    });

                    /* OP 12 VIDEO */
                    ws_send_json(vws, {
                        {"op", 12},
                        {"d", {
                            {"audio_ssrc", audio_ssrc},
                            {"video_ssrc", video_ssrc},
                            {"rtx_ssrc", rtx_ssrc},
                            {"streams", json::array({
                                {
                                    {"type", "video"},
                                    {"rid", "100"},
                                    {"ssrc", video_ssrc},
                                    {"active", true},
                                    {"quality", 100},
                                    {"rtx_ssrc", rtx_ssrc},
                                    {"max_bitrate", (int)cfg.bitrate},
                                    {"max_framerate", (int)cfg.fps},
                                    {"max_resolution", {
                                        {"type", "fixed"},
                                        {"width", (int)cfg.width},
                                        {"height", (int)cfg.height}
                                    }}
                                }
                            })}
                        }}
                    });

                    /* Start Avcap2 HW capture & pumps! */
                    if (!pumps_started) {
                        /* The automatic bitrate starts where the last live of this
                         * preset settled (OP 12 above still announces the preset's). */
                        abr_init(&abr, cfg.bitrate, now_ms());
                        if (abr.enabled) cfg.bitrate = abr.cur_bps;
                        cfg.full_screen = (uint32_t)want_full_screen();
                        cap = stream_avcap_open(&cfg);
                        if (!cap) {
                            pthread_mutex_lock(&g_mtx);
                            g_st.state = STREAM_STATE_ERROR;
                            snprintf(g_st.last_error, sizeof(g_st.last_error), "Avcap2 open failed (is a game open?)");
                            pthread_mutex_unlock(&g_mtx);
                            free(buf);
                            break;
                        }
                        mctx.cap = cap;
                        mctx.full_screen = (int)cfg.full_screen;
                        mctx.dave = dave;
                        mctx.rtp = rtp;
                        mctx.video_ssrc = video_ssrc;
                        mctx.audio_ssrc = audio_ssrc;
                        mctx.stop.store(0);
                        mctx.video_dead.store(0);
                        mctx.rtp_base_ms.store(now_ms());

                        pthread_create(&v_thr, NULL, video_pump_thread, &mctx);
                        pthread_create(&a_thr, NULL, audio_pump_thread, &mctx);
                        pumps_started = 1;

                        pthread_mutex_lock(&g_mtx);
                        g_st.state = STREAM_STATE_LIVE;
                        g_st.last_error[0] = '\0';
                        g_st.width = cfg.width;
                        g_st.height = cfg.height;
                        g_st.fps = cfg.fps;
                        g_st.bitrate = cfg.bitrate;
                        pthread_mutex_unlock(&g_mtx);
                        slog("[stream] === GO LIVE ACTIVE (%ux%u@%u %u bps) ===\n",
                             cfg.width, cfg.height, cfg.fps, cfg.bitrate);
                        abr.win_start = abr.last_change = now_ms();
                        abr_ready = 1;
                        if (abr.enabled)
                            slog("[abr] automatic bitrate on: %u..%u bps, starting at %u%s "
                                 "(off: create /data/discord-ng/no-auto-bitrate)\n",
                                 abr.floor_bps, abr.max_bps, abr.cur_bps,
                                 abr.cur_bps < abr.max_bps ? " where the last live settled" : "");
                        else
                            slog("[abr] automatic bitrate off (/data/discord-ng/no-auto-bitrate)\n");
                    }
                } else if (vop == 11) { /* CLIENTS_CONNECT */
                    if (d.contains("user_ids") && d["user_ids"].is_array()) {
                        for (auto &u : d["user_ids"]) {
                            if (u.is_string()) stream_dave_add_user(dave, u.get<std::string>().c_str());
                        }
                        g_stream_force_kf.store(1);
                    }
                } else if (vop == 13) { /* CLIENT_DISCONNECT */
                    if (d.contains("user_id") && d["user_id"].is_string()) {
                        stream_dave_remove_user(dave, d["user_id"].get<std::string>().c_str());
                    }
                } else if (vop == 21) { /* DAVE_PREPARE_TRANSITION */
                    uint16_t tid = (uint16_t)d.value("transition_id", 0);
                    uint16_t pv  = (uint16_t)d.value("protocol_version", 0);
                    if (stream_dave_prepare_transition(dave, tid, pv)) {
                        ws_send_json(vws, {{"op", 23}, {"d", {{"transition_id", tid}}}});
                    } else if (tid == 0) {
                        /* Applied immediately: viewers need an IDR under the new keys. */
                        g_stream_force_kf.store(1);
                    }
                } else if (vop == 22) { /* DAVE_EXECUTE_TRANSITION */
                    uint16_t tid = (uint16_t)d.value("transition_id", 0);
                    stream_dave_execute_transition(dave, tid);
                    g_stream_force_kf.store(1);
                } else if (vop == 24) { /* DAVE_PREPARE_EPOCH */
                    uint16_t ep = (uint16_t)d.value("epoch", 0);
                    uint16_t pv = (uint16_t)d.value("protocol_version", 0);
                    uint8_t *kp = NULL; size_t kp_len = 0;
                    stream_dave_prepare_epoch(dave, ep, pv, &kp, &kp_len);
                    if (kp && kp_len > 0) {
                        ws_send_dave_bin(vws, 26, kp, kp_len);
                        free(kp);
                    }
                }
            }
        }
        free(buf);
    }

    /* Teardown */
    mctx.stop.store(1);
    if (pumps_started) {
        if (v_thr) pthread_join(v_thr, NULL);
        if (a_thr) pthread_join(a_thr, NULL);
    }
    if (cap) stream_avcap_close(cap);
    if (rtp) stream_rtp_close(rtp);
    if (dave) stream_dave_destroy(dave);
    stream_ws_close(vws);

    pthread_mutex_lock(&g_mtx);
    if (live_start_ms > 0 && now_ms() - live_start_ms >= 30000) g_stream_retry_cnt = 0;
    int auto_reconn = (voice_ws_dropped && (pumps_started || cap_paused_for_game) &&
                       !g_stream_stop.load() && !g_quit.load() &&
                       g_st.in_voice && g_stream_retry_cnt < 5 &&
                       (ws_close_code == 0 || ws_close_code == 1001 || ws_close_code == 1006 || ws_close_code == 4015));
    if (auto_reconn) {
        g_stream_retry_cnt++;
        g_want_stream = 1;
        g_stream_not_before_ms = now_ms() + 1000;
        g_st.state = STREAM_STATE_CONNECTING;
        slog("[stream] Voice WS dropped (code=%u) — auto-reconnecting stream (%d/5)\n",
             (unsigned)ws_close_code, g_stream_retry_cnt);
    } else if (g_st.state != STREAM_STATE_ERROR) {
        g_st.state = STREAM_STATE_IDLE;
    }
    g_st.paused = 0;
    g_st.live_fps = 0;
    g_st.live_video_kbps = 0;
    g_st.dave_version = 0;
    g_stream_thr_running = 0;
    pthread_mutex_unlock(&g_mtx);

    slog("[stream] session thread exited\n");
    return NULL;
}

/* ---- Main Discord Gateway v10 Thread ---- */
struct cached_vc {
    std::string id;
    std::string name;
    std::string cat_name;
    int cat_pos;
    int pos;
};

struct cached_guild {
    std::string id;
    std::string name;
    std::vector<cached_vc> channels;
};

static std::vector<cached_guild> g_guilds;
static uint32_t    g_vc_cmd_seq = 0;
static uint64_t    g_vc_last_poll_ms = 0;
static std::string g_vc_cmd_action;
static std::string g_vc_cmd_guild;
static std::string g_vc_cmd_channel;

struct chat_toast {
    std::string id;
    std::string author;
    std::string avatar;
    std::string text;
    int dm;
    uint64_t ts_ms;
};
static std::vector<chat_toast> g_chat_toasts;

static void push_chat_toast(const json &d) {
    if (!d.is_object()) return;
    std::string cid = d.value("channel_id", "");
    int has_guild = (d.contains("guild_id") && d["guild_id"].is_string() &&
                     !d["guild_id"].get<std::string>().empty()) ? 1 : 0;
    int is_dm = !has_guild;

    std::string author_id, author_name, avatar_url;
    if (d.contains("author") && d["author"].is_object()) {
        const auto &a = d["author"];
        if (a.contains("id") && a["id"].is_string()) author_id = a["id"].get<std::string>();
        if (a.contains("global_name") && a["global_name"].is_string() && !a["global_name"].get<std::string>().empty())
            author_name = a["global_name"].get<std::string>();
        else if (a.contains("username") && a["username"].is_string())
            author_name = a["username"].get<std::string>();
        if (a.contains("avatar") && a["avatar"].is_string() && !a["avatar"].get<std::string>().empty() && !author_id.empty()) {
            avatar_url = "https://cdn.discordapp.com/avatars/" + author_id + "/" +
                         a["avatar"].get<std::string>() + ".png?size=64";
        }
    }
    if (d.contains("member") && d["member"].is_object()) {
        const auto &m = d["member"];
        if (m.contains("nick") && m["nick"].is_string() && !m["nick"].get<std::string>().empty())
            author_name = m["nick"].get<std::string>();
    }
    if (author_name.empty()) author_name = "Discord";

    std::string text = (d.contains("content") && d["content"].is_string()) ? d["content"].get<std::string>() : "";
    if (text.empty()) {
        if (d.contains("attachments") && d["attachments"].is_array() && !d["attachments"].empty())
            text = "[Attachment]";
        else if (d.contains("sticker_items") && d["sticker_items"].is_array() && !d["sticker_items"].empty())
            text = "[Sticker]";
        else if (d.contains("embeds") && d["embeds"].is_array() && !d["embeds"].empty())
            text = "[Embed]";
        else
            return;
    }
    for (char &c : text) {
        if (c == '\r' || c == '\n' || c == '\t') c = ' ';
    }
    if (text.size() > 110) {
        size_t cut = 107;
        while (cut > 0 && ((unsigned char)text[cut] & 0xC0) == 0x80) cut--;
        text.resize(cut);
        text += "...";
    }

    uint64_t now = now_ms();
    pthread_mutex_lock(&g_mtx);
    int is_self = (!author_id.empty() && g_st.user_id[0] && author_id == g_st.user_id);
    int is_vc_chat = (!cid.empty() && g_st.in_voice && g_st.channel_id[0] && cid == g_st.channel_id);
    if (!is_self && (is_dm || is_vc_chat)) {
        chat_toast t;
        t.id = d.value("id", "");
        t.author = author_name;
        t.avatar = avatar_url;
        t.text = text;
        t.dm = is_dm;
        t.ts_ms = now;
        g_chat_toasts.push_back(std::move(t));
        while (g_chat_toasts.size() > 3) g_chat_toasts.erase(g_chat_toasts.begin());
    }
    pthread_mutex_unlock(&g_mtx);
}

static bool parse_guild_channels(const json &g, cached_guild &out) {
    if (!g.is_object()) return false;
    out.id = g.value("id", "");
    const json *props = (g.contains("properties") && g["properties"].is_object()) ? &g["properties"] : &g;
    out.name = props->value("name", "");
    if (out.id.empty() || out.name.empty()) return false;

    std::map<std::string, std::pair<std::string, int>> cats;
    if (g.contains("channels") && g["channels"].is_array()) {
        for (const auto &ch : g["channels"]) {
            if (!ch.is_object()) continue;
            if (ch.value("type", -1) == 4) {
                std::string cid = ch.value("id", "");
                if (!cid.empty()) cats[cid] = {ch.value("name", ""), ch.value("position", 0)};
            }
        }
        for (const auto &ch : g["channels"]) {
            if (!ch.is_object()) continue;
            int ty = ch.value("type", -1);
            if (ty != 2 && ty != 13) continue; /* GUILD_VOICE or GUILD_STAGE_VOICE */
            cached_vc vc;
            vc.id = ch.value("id", "");
            vc.name = ch.value("name", "");
            vc.pos = ch.value("position", 0);
            vc.cat_pos = -1; /* uncategorized first, matching Discord */
            if (ch.contains("parent_id") && ch["parent_id"].is_string()) {
                auto it = cats.find(ch["parent_id"].get<std::string>());
                if (it != cats.end()) {
                    vc.cat_name = it->second.first;
                    vc.cat_pos = it->second.second;
                }
            }
            if (!vc.id.empty() && !vc.name.empty()) out.channels.push_back(std::move(vc));
        }
    }
    if (out.channels.empty()) return false;
    std::sort(out.channels.begin(), out.channels.end(), [](const cached_vc &a, const cached_vc &b) {
        if (a.cat_pos != b.cat_pos) return a.cat_pos < b.cat_pos;
        if (a.pos != b.pos) return a.pos < b.pos;
        return a.id < b.id;
    });
    return true;
}

static void cache_guilds_from_ready(const json &d) {
    if (!d.contains("guilds") || !d["guilds"].is_array()) return;
    std::vector<cached_guild> list;
    for (const auto &g : d["guilds"]) {
        cached_guild cg;
        if (parse_guild_channels(g, cg)) list.push_back(std::move(cg));
    }
    pthread_mutex_lock(&g_mtx);
    g_guilds = std::move(list);
    pthread_mutex_unlock(&g_mtx);
}

static void cache_single_guild(const json &g) {
    cached_guild cg;
    if (!parse_guild_channels(g, cg)) return;
    pthread_mutex_lock(&g_mtx);
    bool found = false;
    for (auto &ex : g_guilds) {
        if (ex.id == cg.id) { ex = std::move(cg); found = true; break; }
    }
    if (!found) g_guilds.push_back(std::move(cg));
    pthread_mutex_unlock(&g_mtx);
}

/* Finds the user's own voice state in d.guilds[].voice_states (READY or
 * READY_SUPPLEMENTAL). Returns true and fills the IDs when found. */
static bool find_self_voice(const json &d, const std::string &uid,
                            std::string &gid, std::string &cid, std::string &vsid) {
    if (uid.empty() || !d.contains("guilds") || !d["guilds"].is_array()) return false;
    for (const auto &g : d["guilds"]) {
        if (!g.is_object() || !g.contains("voice_states") || !g["voice_states"].is_array()) continue;
        for (const auto &vs : g["voice_states"]) {
            if (vs.value("user_id", "") == uid &&
                vs.contains("channel_id") && vs["channel_id"].is_string()) {
                gid = g.value("id", "");
                cid = vs["channel_id"].get<std::string>();
                vsid = vs.value("session_id", "");
                return true;
            }
        }
    }
    return false;
}

/* Sleep up to ms, waking early on shutdown. */
static void gw_sleep(uint64_t ms) {
    for (uint64_t t = 0; t < ms && !g_quit.load(); t += 100) usleep(100000);
}

static uint64_t rand_ms(uint64_t lo, uint64_t hi) {
    return lo + (uint64_t)random() % (hi - lo + 1);
}

/* Reconnects RESUME the existing session like the official clients, instead of
 * opening a new session with IDENTIFY each time. A fresh IDENTIFY only happens
 * at startup or when Discord says the session can't be resumed. */
static void *main_gw_thread(void *arg) {
    (void)arg;
    srandom((unsigned)now_ms());

    std::string resume_host;      /* from READY.resume_gateway_url */
    int64_t resume_seq = -1;
    bool can_resume = false;
    uint64_t backoff_ms = 1000;

    while (!g_quit.load()) {
        bool resuming = can_resume && !g_session_id.empty();
        const char *host = resuming && !resume_host.empty() ? resume_host.c_str() : "gateway.discord.gg";
        slog("[gw] %s wss://%s/?encoding=json&v=9\n", resuming ? "resuming via" : "connecting to", host);
        stream_ws_t *ws = stream_ws_connect(host, 443, "/?encoding=json&v=9");
        if (!ws) {
            if (resuming) resume_host.clear(); /* fall back to the main gateway host */
            gw_sleep(backoff_ms + rand_ms(0, 1000));
            backoff_ms = backoff_ms * 2 > 60000 ? 60000 : backoff_ms * 2;
            continue;
        }

        pthread_mutex_lock(&g_mtx);
        g_main_ws = ws;
        g_st.gw_connected = 1;
        pthread_mutex_unlock(&g_mtx);

        uint64_t hb_interval = 41250;
        uint64_t last_hb = now_ms();
        uint64_t last_ping = now_ms();
        uint64_t last_pres = 0;
        uint64_t last_focus = 0;
        int64_t last_seq = resuming ? resume_seq : -1;
        int sent_identify = 0;
        int got_ready = 0;
        bool hb_acked = true;
        std::string cur_game_tid = "\x01";
        int64_t game_start_ms = 0;
        uint16_t gw_close = 0;
        uint64_t retry_ms = 0;        /* set by INVALID_SESSION: wait before reconnecting */

        while (!g_quit.load()) {
            uint64_t t = now_ms();
            if (sent_identify && t - last_hb >= hb_interval) {
                if (!hb_acked) {
                    /* No HEARTBEAT_ACK since the last beat: the connection is dead. */
                    slog("[gw] heartbeat not acknowledged, reconnecting\n");
                    break;
                }
                json hb = {{"op", 1}, {"d", last_seq >= 0 ? json(last_seq) : json(nullptr)}};
                ws_send_json(ws, hb);
                last_hb = t;
                hb_acked = false;
            }
            if (t - last_focus >= 1000) {
                last_focus = t;
                g_focused_app.store(presence_focused_app_id());
            }
            if (got_ready && (last_pres == 0 || t - last_pres >= 5000)) {
                last_pres = t;
                char gtid[16] = {0}, gname[128] = {0};
                uint32_t gapp = 0;
                presence_detect_game(gtid, sizeof(gtid), gname, sizeof(gname), &gapp);
                if (g_user_away.load()) {
                    /* Rest mode keeps the game suspended, but nobody is playing it. */
                    gtid[0] = '\0';
                    gname[0] = '\0';
                    gapp = 0;
                }
                g_game_app.store(gapp);
                int icon_ready = g_pres_dirty.exchange(0);
                if (cur_game_tid != gtid || icon_ready) {
                    if (cur_game_tid != gtid) game_start_ms = stream_ws_utc_now_ms();
                    cur_game_tid = gtid;
                    g_no_game.store(gtid[0] == 0);
                    pthread_mutex_lock(&g_mtx);
                    snprintf(g_st.game_title_id, sizeof(g_st.game_title_id), "%s", gtid);
                    snprintf(g_st.game_title, sizeof(g_st.game_title), "%s", gname);
                    pthread_mutex_unlock(&g_mtx);

                    json acts = json::array();
                    if (gname[0]) {
                        json act = {
                            {"name", std::string(gname)},
                            {"type", 0},
                            {"details", "Playing on PlayStation 5"},
                            {"timestamps", {{"start", game_start_ms}}}
                        };
                        std::string icon = presence_icon(gtid);
                        if (!icon.empty()) {
                            act["application_id"] = DNG_PRESENCE_APP_ID;
                            act["assets"] = {{"large_image", icon}, {"large_text", std::string(gname)}};
                        }
                        acts.push_back(act);
                    }
                    json pres = {
                        {"op", 3},
                        {"d", {
                            {"since", 0},
                            {"activities", acts},
                            {"status", "online"},
                            {"afk", false}
                        }}
                    };
                    ws_send_json(ws, pres);
                    slog("[presence] active game: %s '%s' -> OP 3 PRESENCE_UPDATE\n",
                         gtid[0] ? gtid : "(none)", gname[0] ? gname : "Home");
                }
            }

            /* Check pending UI actions */
            int do_claim_voice = 0, do_create = 0, do_delete = 0, do_launch = 0;
            int use_bridge_now = 0;
            std::string gid, cid, skey;
            pthread_mutex_lock(&g_mtx);
            if (g_want_stop) {
                g_want_stop = 0;
                g_want_stream = 0;
                g_waiting_voice_claim = 0;
                g_stream_stop.store(1);
                use_bridge_now = g_use_bridge;
                if (!g_stream_key.empty()) {
                    skey = g_stream_key;
                    g_stream_key.clear();
                    do_delete = 1;
                }
                g_have_stream_create = 0;
                g_have_stream_server = 0;
                if (!g_stream_thr_running && g_st.state != STREAM_STATE_ERROR)
                    g_st.state = STREAM_STATE_IDLE;
            } else if (g_want_stream && g_st.in_voice && !g_stream_thr_running &&
                       !g_stream_key.empty()) {
                /* Discord still holds our previous stream (the stream connection
                 * dropped, or a start timed out after STREAM_CREATE). It doesn't
                 * answer a new STREAM_CREATE until that one is deleted. */
                skey = g_stream_key;
                g_stream_key.clear();
                use_bridge_now = g_use_bridge;
                do_delete = 1;
                g_st.state = STREAM_STATE_CONNECTING;
                g_stream_not_before_ms = t + 1500;
            } else if (g_want_stream && g_st.in_voice && !g_stream_thr_running &&
                       t >= g_stream_not_before_ms) {
                g_want_stream = 0;
                gid = g_st.guild_id;
                cid = g_st.channel_id;
                g_have_stream_create = 0;
                g_have_stream_server = 0;
                g_st.state = STREAM_STATE_CONNECTING;
                g_connect_start_ms = t;
                g_st.last_error[0] = '\0';
                g_st.video_frames = 0;
                g_st.video_keyframes = 0;
                g_st.video_bytes = 0;
                g_st.audio_packets = 0;
                g_st.audio_bytes = 0;
                if (g_voice_session_id != g_session_id && bridge_is_ready()) {
                    /* Simultaneous Game Base voice + Go Live via SceDiscordDaemon bridge! */
                    dd_bridge_ctx bctx;
                    if (bridge_read(&bctx) == 0) {
                        g_dd_last_sc_seq = bctx.sc_seq;
                        g_dd_last_ssu_seq = bctx.ssu_seq;
                    }
                    g_use_bridge = 1;
                    use_bridge_now = 1;
                    g_waiting_voice_claim = 0;
                    do_create = 1;
                } else if (g_voice_session_id != g_session_id && g_dd_pid > 0) {
                    /* SceDiscordDaemon is active — never send OP 4 voice-claim (which would kick PS5 out of voice!) */
                    slog("[gw] daemon bridge armed (pid=%d) but gw_ws not captured yet — aborting start to keep voice alive\n", (int)g_dd_pid);
                    g_use_bridge = 0;
                    g_st.state = STREAM_STATE_IDLE;
                    snprintf(g_st.last_error, sizeof(g_st.last_error), "voice bridge warming up, retry");
                } else if (g_voice_session_id != g_session_id) {
                    g_use_bridge = 0;
                    use_bridge_now = 0;
                    g_waiting_voice_claim = 1;
                    do_claim_voice = 1;
                } else {
                    g_use_bridge = 0;
                    use_bridge_now = 0;
                    g_waiting_voice_claim = 0;
                    do_create = 1;
                }
            }
            if (g_st.state == STREAM_STATE_CONNECTING && !g_stream_thr_running &&
                g_connect_start_ms > 0 && t - g_connect_start_ms >= 15000) {
                g_connect_start_ms = 0;
                g_waiting_voice_claim = 0;
                g_have_stream_create = 0;
                g_have_stream_server = 0;
                if (g_stream_retry_cnt > 0 && g_stream_retry_cnt < 5 && g_st.in_voice) {
                    /* An auto-reconnect attempt got no answer: try the next one. */
                    g_stream_retry_cnt++;
                    g_want_stream = 1;
                    g_stream_not_before_ms = t + 2000ULL * (uint64_t)g_stream_retry_cnt;
                    slog("[gw] connect timed out after 15s -> auto-reconnect attempt %d/5\n",
                         g_stream_retry_cnt);
                } else if (!g_timeout_retried && g_st.in_voice && g_st.channel_id[0] && g_st.user_id[0]) {
                    /* No answer at all to STREAM_CREATE: Discord still holds a stream of
                     * ours, left by the previous run of the payload, and answers nothing
                     * until it is gone (a console log showed it expiring 2 min later).
                     * Delete it by its key and ask again, once. */
                    g_timeout_retried = 1;
                    g_stream_key = g_st.guild_id[0]
                        ? std::string("guild:") + g_st.guild_id + ":" + g_st.channel_id + ":" + g_st.user_id
                        : std::string("call:") + g_st.channel_id + ":" + g_st.user_id;
                    g_want_stream = 1; /* the branch above sends OP 19, then OP 18 1.5 s later */
                    slog("[gw] connect timed out after 15s -> deleting a leftover stream of ours, then retrying\n");
                } else {
                    slog("[gw] connect timed out after 15s -> resetting to idle\n");
                    g_connect_timeout_ms = t;
                    g_st.state = STREAM_STATE_IDLE;
                    g_stream_retry_cnt = 0;
                    snprintf(g_st.last_error, sizeof(g_st.last_error), "connect timeout");
                }
            }
            if (!do_delete && !g_want_stream && !g_stream_thr_running && !g_stream_key.empty() &&
                (g_st.state == STREAM_STATE_IDLE || g_st.state == STREAM_STATE_ERROR)) {
                /* We gave up (or the session ended on an error), but Discord still
                 * holds our stream: without a delete it stays "Live" in voice and
                 * Stop does nothing because we're already idle. */
                skey = g_stream_key;
                g_stream_key.clear();
                use_bridge_now = g_use_bridge;
                do_delete = 1;
            }
            if (g_use_bridge && !g_stream_thr_running) {
                dd_bridge_ctx bctx;
                if (bridge_read(&bctx) == 0) {
                    if (bctx.sc_seq != g_dd_last_sc_seq) {
                        g_dd_last_sc_seq = bctx.sc_seq;
                        bctx.sc_stream_key[sizeof(bctx.sc_stream_key) - 1] = '\0';
                        bctx.sc_rtc_server_id[sizeof(bctx.sc_rtc_server_id) - 1] = '\0';
                        bctx.sc_rtc_channel_id[sizeof(bctx.sc_rtc_channel_id) - 1] = '\0';
                        if (!bctx.sc_rtc_server_id[0] || !bctx.sc_rtc_channel_id[0]) {
                            /* Seen right after STREAM_DELETE: no RTC server yet. Accepting it
                             * would mark a stream as created with nothing to connect to. */
                            /* The key ends in the streamer's user id; the logger masks
                             * ids, so say whether it's ours. */
                            const char *k = bctx.sc_stream_key;
                            size_t kl = strlen(k), ul = strlen(g_st.user_id);
                            int self = (ul > 0 && kl > ul && k[kl - ul - 1] == ':' &&
                                        strcmp(k + kl - ul, g_st.user_id) == 0);
                            slog("[bridge] ignored STREAM_CREATE without rtc server (key=%s, %s)\n",
                                 k, self ? "ours" : "another user's");
                            if (self && !g_stream_thr_running &&
                                !(g_last_deleted_key == k && t - g_last_deleted_ms < 10000)) {
                                /* Discord still holds a stream of ours with no server, e.g.
                                 * left by an earlier run of the payload. It won't answer a
                                 * new STREAM_CREATE until that one is deleted. */
                                slog("[bridge] stale stream of ours -> deleting it\n");
                                if (g_stream_key.empty()) g_stream_key = k;
                                if (g_st.state == STREAM_STATE_CONNECTING && !g_want_stream) {
                                    g_want_stream = 1; /* re-send STREAM_CREATE after the delete */
                                } else if (g_st.state == STREAM_STATE_IDLE && !g_want_stream &&
                                           g_st.in_voice && g_connect_timeout_ms &&
                                           t - g_connect_timeout_ms < 300000) {
                                    /* This stale stream is why the start the user asked for
                                     * timed out (seen 40 s after a payload restart): start
                                     * again once it is deleted instead of leaving them idle. */
                                    slog("[bridge] restarting the Go Live that timed out on it\n");
                                    g_connect_timeout_ms = 0;
                                    g_want_stream = 1;
                                    g_st.state = STREAM_STATE_CONNECTING;
                                    g_st.last_error[0] = '\0';
                                }
                            }
                        } else {
                            g_stream_key     = bctx.sc_stream_key;
                            g_rtc_server_id  = bctx.sc_rtc_server_id;
                            g_rtc_channel_id = bctx.sc_rtc_channel_id;
                            g_have_stream_create = 1;
                            slog("[bridge] STREAM_CREATE key=%s rtc_srv=%s rtc_ch=%s\n",
                                 g_stream_key.c_str(), g_rtc_server_id.c_str(), g_rtc_channel_id.c_str());
                        }
                    }
                    if (bctx.ssu_seq != g_dd_last_ssu_seq) {
                        g_dd_last_ssu_seq = bctx.ssu_seq;
                        bctx.ssu_endpoint[sizeof(bctx.ssu_endpoint) - 1] = '\0';
                        bctx.ssu_token[sizeof(bctx.ssu_token) - 1] = '\0';
                        g_stream_endpoint = bctx.ssu_endpoint;
                        g_stream_token    = bctx.ssu_token;
                        if (!g_stream_endpoint.empty() && !g_stream_token.empty()) {
                            g_have_stream_server = 1;
                        }
                        slog("[bridge] STREAM_SERVER_UPDATE endpoint=%s\n", g_stream_endpoint.c_str());
                    }
                }
            }
            if (g_have_stream_create && g_have_stream_server && !g_stream_thr_running) {
                g_have_stream_create = 0;
                g_have_stream_server = 0;
                g_stream_stop.store(0);
                g_stream_thr_running = 1;
                do_launch = 1;
            }
            if (g_stream_thr_running && !g_stream_key.empty() && t - last_ping >= 20000) {
                skey = g_stream_key;
                use_bridge_now = g_use_bridge;
                last_ping = t;
            }
            pthread_mutex_unlock(&g_mtx);

            if (do_delete) {
                slog("[gw] sending OP 19 STREAM_DELETE (%s, bridge=%d)\n", skey.c_str(), use_bridge_now);
                pthread_mutex_lock(&g_mtx);
                g_last_deleted_key = skey;
                g_last_deleted_ms = t;
                pthread_mutex_unlock(&g_mtx);
                json j = {{"op", 19}, {"d", {{"stream_key", skey}}}};
                if (use_bridge_now) bridge_send_json(j); else ws_send_json(ws, j);
            } else if (!skey.empty() && !do_create && !do_claim_voice) {
                json j = {{"op", 21}, {"d", {{"stream_key", skey}}}};
                if (use_bridge_now) bridge_send_json(j); else ws_send_json(ws, j);
            }
            if (do_claim_voice) {
                slog("[gw] claiming voice session via OP 4 (guild=%s chan=%s)\n", gid.c_str(), cid.c_str());
                json vsu = {
                    {"op", 4},
                    {"d", {
                        {"guild_id", gid.empty() ? json(nullptr) : json(gid)},
                        {"channel_id", cid},
                        {"self_mute", false},
                        {"self_deaf", false},
                        {"self_video", false}
                    }}
                };
                ws_send_json(ws, vsu);
            }
            if (do_create) {
                slog("[gw] sending OP 18 STREAM_CREATE (guild=%s chan=%s bridge=%d)\n",
                     gid.c_str(), cid.c_str(), use_bridge_now);
                json sc = {
                    {"op", 18},
                    {"d", {
                        {"type", gid.empty() ? "call" : "guild"},
                        {"guild_id", gid.empty() ? json(nullptr) : json(gid)},
                        {"channel_id", cid},
                        {"preferred_region", nullptr}
                    }}
                };
                if (use_bridge_now) {
                    int brc = bridge_send_json(sc);
                    usleep(100000); /* wait 100ms for ws_poll tick */
                    dd_bridge_ctx bctx;
                    if (bridge_read(&bctx) == 0) {
                        slog("[bridge] +100ms(rc=%d): gw_ws=%#lx poll_ws=%#lx poll_st=%llu gw_send=%llu ws_poll=%llu cmd_sent=%llu ready=%u sc=%u ssu=%u\n",
                             brc, (unsigned long)bctx.gw_ws, (unsigned long)bctx.last_poll_ws,
                             (unsigned long long)bctx.last_poll_state,
                             (unsigned long long)bctx.cnt_gw_send,
                             (unsigned long long)bctx.cnt_ws_poll,
                             (unsigned long long)bctx.cnt_cmd_sent,
                             bctx.cmd_ready, bctx.sc_seq, bctx.ssu_seq);
                    }
                    if (brc != 0) {
                        pthread_mutex_lock(&g_mtx);
                        if (g_st.state == STREAM_STATE_CONNECTING && !g_stream_thr_running) {
                            g_st.state = STREAM_STATE_IDLE;
                            g_connect_start_ms = 0;
                            snprintf(g_st.last_error, sizeof(g_st.last_error), "bridge write failed, retry");
                        }
                        pthread_mutex_unlock(&g_mtx);
                    }
                } else {
                    ws_send_json(ws, sc);
                }
            }
            int want_pause = g_want_paused.exchange(-1);
            std::string pause_key;
            int pause_bridge = 0;
            pthread_mutex_lock(&g_mtx);
            if (want_pause >= 0 && !g_stream_key.empty()) {
                pause_key = g_stream_key;
                pause_bridge = g_use_bridge;
            }
            pthread_mutex_unlock(&g_mtx);
            if (want_pause >= 0 && !pause_key.empty()) {
                json pj = {
                    {"op", 22},
                    {"d", {{"stream_key", pause_key}, {"paused", want_pause != 0}}}
                };
                if (pause_bridge) bridge_send_json(pj); else ws_send_json(ws, pj);
            }

            if (do_launch) {
                pthread_create(&g_stream_thr, NULL, stream_session_thread, NULL);
                pthread_detach(g_stream_thr);
            }

            uint8_t op_ws = 0;
            uint8_t *buf = NULL;
            size_t len = 0;
            uint16_t close_code = 0;
            int rr = stream_ws_recv(ws, 100, &op_ws, &buf, &len, &close_code);
            if (rr < 0) {
                slog("[gw] Main WS closed (code=%u)\n", (unsigned)close_code);
                gw_close = close_code;
                break;
            }
            if (rr == 0) continue;

            if (op_ws == WS_OP_TEXT) {
                json msg = json::parse((const char *)buf, (const char *)buf + len, nullptr, false);
                if (!msg.is_discarded() && msg.contains("op")) {
                    int op = msg["op"].get<int>();
                    if (msg.contains("s") && msg["s"].is_number_integer()) {
                        last_seq = msg["s"].get<int64_t>();
                    }
                    if (op == 10) { /* HELLO */
                        if (msg.contains("d") && msg["d"].contains("heartbeat_interval"))
                            hb_interval = (uint64_t)msg["d"]["heartbeat_interval"].get<double>();
                        if (resuming) {
                            json res = {
                                {"op", 6},
                                {"d", {{"token", g_token}, {"session_id", g_session_id}, {"seq", last_seq}}}
                            };
                            ws_send_json(ws, res);
                        } else {
                            /* Web-consistent IDENTIFY matching the QR remote-auth session:
                             * same Chrome/Windows super properties, no bot/OAuth2 "intents". */
                            json ident = {
                                {"op", 2},
                                {"d", {
                                    {"token", g_token},
                                    {"capabilities", 30717},
                                    {"properties", json::parse(dng_ident_web_properties())},
                                    {"presence", {
                                        {"status", "online"},
                                        {"since", 0},
                                        {"activities", json::array()},
                                        {"afk", false}
                                    }},
                                    {"compress", false},
                                    {"client_state", {
                                        {"guild_versions", json::object()}
                                    }}
                                }}
                            };
                            ws_send_json(ws, ident);
                        }
                        sent_identify = 1;
                        /* First heartbeat after interval * jitter, as the spec asks. */
                        last_hb = now_ms() - rand_ms(0, hb_interval);
                        hb_acked = true;
                    } else if (op == 11) { /* HEARTBEAT_ACK */
                        hb_acked = true;
                    } else if (op == 1) { /* server asks for a heartbeat now */
                        json hb = {{"op", 1}, {"d", last_seq >= 0 ? json(last_seq) : json(nullptr)}};
                        ws_send_json(ws, hb);
                    } else if (op == 7) { /* RECONNECT: resume on a new connection */
                        slog("[gw] server requested reconnect\n");
                        free(buf);
                        break;
                    } else if (op == 9) { /* INVALID_SESSION */
                        bool resumable = msg.contains("d") && msg["d"].is_boolean() && msg["d"].get<bool>();
                        slog("[gw] session invalidated (resumable=%d)\n", (int)resumable);
                        if (!resumable) can_resume = false;
                        retry_ms = rand_ms(1000, 5000);
                        free(buf);
                        break;
                    } else if (op == 0 && msg.contains("t") && msg["t"].is_string()) {
                        std::string evt = msg["t"].get<std::string>();
                        const json &d = msg["d"];

                        if (evt == "READY") {
                            std::string uid = d.contains("user") ? d["user"].value("id", "") : "";
                            std::string uname = d.contains("user") ? d["user"].value("username", "") : "";
                            std::string sid = d.value("session_id", "");

                            std::string found_gid, found_cid, found_vsid;
                            find_self_voice(d, uid, found_gid, found_cid, found_vsid);
                            cache_guilds_from_ready(d);

                            pthread_mutex_lock(&g_mtx);
                            g_session_id = sid;
                            snprintf(g_st.user_id, sizeof(g_st.user_id), "%s", uid.c_str());
                            snprintf(g_st.username, sizeof(g_st.username), "%s", uname.c_str());
                            if (!found_cid.empty()) {
                                snprintf(g_st.guild_id, sizeof(g_st.guild_id), "%s", found_gid.c_str());
                                snprintf(g_st.channel_id, sizeof(g_st.channel_id), "%s", found_cid.c_str());
                                g_voice_session_id = found_vsid;
                                g_st.in_voice = 1;
                            }
                            pthread_mutex_unlock(&g_mtx);
                            got_ready = 1;
                            last_pres = 0;
                            std::string rurl = d.value("resume_gateway_url", "");
                            if (rurl.rfind("wss://", 0) == 0) rurl.erase(0, 6);
                            while (!rurl.empty() && rurl.back() == '/') rurl.pop_back();
                            resume_host = rurl;
                            can_resume = true;
                            backoff_ms = 1000;
                            log_redact_secret(uname.c_str());
                            log_redact_secret(uid.c_str());
                            log_redact_secret(sid.c_str());
                            slog("[gw] READY in_voice=%d\n", !found_cid.empty());
                        } else if (evt == "READY_SUPPLEMENTAL") {
                            /* With PRIORITIZED_READY_PAYLOAD (capability 32), guild voice
                             * states can arrive here instead of in READY. */
                            std::string gid, cid, vsid;
                            pthread_mutex_lock(&g_mtx);
                            std::string uid = g_st.user_id;
                            pthread_mutex_unlock(&g_mtx);
                            if (find_self_voice(d, uid, gid, cid, vsid)) {
                                pthread_mutex_lock(&g_mtx);
                                snprintf(g_st.guild_id, sizeof(g_st.guild_id), "%s", gid.c_str());
                                snprintf(g_st.channel_id, sizeof(g_st.channel_id), "%s", cid.c_str());
                                g_voice_session_id = vsid;
                                g_st.in_voice = 1;
                                pthread_mutex_unlock(&g_mtx);
                                slog("[gw] READY_SUPPLEMENTAL in_voice=1\n");
                            }
                        } else if (evt == "RESUMED") {
                            got_ready = 1;
                            last_pres = 0;
                            backoff_ms = 1000;
                            slog("[gw] RESUMED\n");
                        } else if (evt == "GUILD_CREATE") {
                            cache_single_guild(d);
                        } else if (evt == "MESSAGE_CREATE") {
                            push_chat_toast(d);
                        } else if (evt == "VOICE_STATE_UPDATE") {
                            std::string uid = d.value("user_id", "");
                            std::string vsid = d.value("session_id", "");
                            pthread_mutex_lock(&g_mtx);
                            if (uid == g_st.user_id) {
                                if (d.contains("channel_id") && d["channel_id"].is_string()) {
                                    std::string cid_new = d["channel_id"].get<std::string>();
                                    std::string gid_new = (d.contains("guild_id") && d["guild_id"].is_string())
                                                          ? d["guild_id"].get<std::string>() : "";
                                    snprintf(g_st.guild_id, sizeof(g_st.guild_id), "%s", gid_new.c_str());
                                    snprintf(g_st.channel_id, sizeof(g_st.channel_id), "%s", cid_new.c_str());
                                    g_voice_session_id = vsid;
                                    g_st.in_voice = 1;
                                    int ours = (vsid == g_session_id);
                                    slog("[gw] self joined voice guild=%s chan=%s vsid=%.8s ours=%d\n",
                                         gid_new.c_str(), cid_new.c_str(), vsid.c_str(), ours);
                                    if (g_waiting_voice_claim && ours) {
                                        g_waiting_voice_claim = 0;
                                        g_want_stream = 1;
                                    }
                                } else {
                                    g_st.in_voice = 0;
                                    g_st.guild_id[0] = '\0';
                                    g_st.channel_id[0] = '\0';
                                    g_voice_session_id.clear();
                                    g_waiting_voice_claim = 0;
                                    g_want_stop = 1;
                                    slog("[gw] self left voice -> stopping stream\n");
                                }
                            }
                            pthread_mutex_unlock(&g_mtx);
                        } else if (evt == "STREAM_CREATE") {
                            pthread_mutex_lock(&g_mtx);
                            g_stream_key     = d.value("stream_key", "");
                            g_rtc_server_id  = d.value("rtc_server_id", "");
                            g_rtc_channel_id = d.value("rtc_channel_id", "");
                            g_st.viewer_count = (d.contains("viewer_ids") && d["viewer_ids"].is_array())
                                                ? (uint32_t)d["viewer_ids"].size() : 0;
                            g_have_stream_create = 1;
                            pthread_mutex_unlock(&g_mtx);
                            slog("[gw] STREAM_CREATE key=%s rtc_srv=%s rtc_ch=%s\n",
                                 g_stream_key.c_str(), g_rtc_server_id.c_str(), g_rtc_channel_id.c_str());
                        } else if (evt == "STREAM_UPDATE") {
                            pthread_mutex_lock(&g_mtx);
                            if (d.contains("viewer_ids") && d["viewer_ids"].is_array()) {
                                g_st.viewer_count = (uint32_t)d["viewer_ids"].size();
                            }
                            pthread_mutex_unlock(&g_mtx);
                        } else if (evt == "STREAM_SERVER_UPDATE") {
                            pthread_mutex_lock(&g_mtx);
                            g_stream_endpoint = d.value("endpoint", "");
                            g_stream_token    = d.value("token", "");
                            if (!g_stream_endpoint.empty() && !g_stream_token.empty()) {
                                g_have_stream_server = 1;
                            }
                            pthread_mutex_unlock(&g_mtx);
                            slog("[gw] STREAM_SERVER_UPDATE endpoint=%s\n", g_stream_endpoint.c_str());
                        } else if (evt == "STREAM_DELETE") {
                            std::string reason = d.value("reason", "");
                            slog("[gw] STREAM_DELETE reason=%s\n", reason.c_str());
                            pthread_mutex_lock(&g_mtx);
                            g_stream_stop.store(1);
                            g_stream_key.clear();
                            g_st.viewer_count = 0;
                            if (!g_stream_thr_running) {
                                g_st.state = STREAM_STATE_ERROR;
                                snprintf(g_st.last_error, sizeof(g_st.last_error),
                                         "Stream closed by Discord (%s)",
                                         reason.empty() ? "unknown" : reason.c_str());
                            }
                            pthread_mutex_unlock(&g_mtx);
                        }
                    }
                }
            }
            free(buf);
        }

        pthread_mutex_lock(&g_mtx);
        g_main_ws = NULL;
        g_st.gw_connected = 0;
        pthread_mutex_unlock(&g_mtx);
        stream_ws_close(ws);

        /* 4004 = Authentication failed: the token was revoked (e.g. the user logged
         * out of the Discord session it came from). Retrying can never succeed, so
         * ask for a fresh sign-in on the next launch instead. */
        if (gw_close == 4004) {
            int fd = open(REAUTH_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0600);
            if (fd >= 0) close(fd);
            pthread_mutex_lock(&g_mtx);
            snprintf(g_st.last_error, sizeof(g_st.last_error),
                     "Discord sign-in expired. Relaunch Discord NG to sign in again.");
            pthread_mutex_unlock(&g_mtx);
            slog("[gw] token rejected by Discord (4004) — sign-in required on next launch\n");
            dng_notify("Discord NG: your Discord sign-in expired. Relaunch Discord NG to sign in again.");
            break;
        }
        /* 4007 invalid seq, 4009 session timed out, 4010+ fatal: start a new session. */
        if (gw_close == 4007 || gw_close == 4009 || gw_close >= 4010) can_resume = false;
        resume_seq = last_seq;

        if (g_quit.load()) break;
        if (retry_ms) {
            gw_sleep(retry_ms);
        } else if (got_ready) {
            gw_sleep(rand_ms(500, 1500)); /* a working session dropped: come back quickly */
        } else {
            gw_sleep(backoff_ms + rand_ms(0, 1000));
            backoff_ms = backoff_ms * 2 > 60000 ? 60000 : backoff_ms * 2;
        }
    }
    return NULL;
}

/* ---- Public C API ---- */
extern "C" int stream_gw_start(void) {
    std::string user;
    if (load_discord_token(g_token, user) != 0) {
        slog("[gw] ERROR: no Discord token in vault.bin or token.txt\n");
        pthread_mutex_lock(&g_mtx);
        snprintf(g_st.last_error, sizeof(g_st.last_error),
                 "No Discord token found (log in with ps5-discord-ng first)");
        pthread_mutex_unlock(&g_mtx);
        return -1;
    }
    pthread_mutex_lock(&g_mtx);
    memset(&g_st, 0, sizeof(g_st));
    g_st.state = STREAM_STATE_IDLE;
    snprintf(g_st.username, sizeof(g_st.username), "%s", user.c_str());
    g_session_id.clear();
    g_voice_session_id.clear();
    g_stream_key.clear();
    g_want_stream = 0;
    g_want_stop = 0;
    pthread_mutex_unlock(&g_mtx);

    g_stream_stop.store(0);
    g_quit.store(0);
    if (pthread_create(&g_gw_thr, NULL, main_gw_thread, NULL) == 0) {
        g_gw_thr_started = 1;
        return 0;
    }
    return -1;
}

extern "C" void stream_gw_stop_all(void) {
    g_stream_stop.store(1);
    g_quit.store(1);
    if (g_gw_thr_started) {
        pthread_join(g_gw_thr, NULL);
        g_gw_thr_started = 0;
    }
}

extern "C" int stream_gw_request_start(uint32_t width, uint32_t height, uint32_t fps, uint32_t bitrate) {
    pthread_mutex_lock(&g_mtx);
    if (!g_st.gw_connected) {
        snprintf(g_st.last_error, sizeof(g_st.last_error), "Not connected to Discord Gateway");
        pthread_mutex_unlock(&g_mtx);
        return -1;
    }
    if (!g_st.in_voice) {
        snprintf(g_st.last_error, sizeof(g_st.last_error), "Join a Discord voice channel first!");
        pthread_mutex_unlock(&g_mtx);
        return -1;
    }
    if (g_stream_thr_running || g_st.state == STREAM_STATE_CONNECTING) {
        /* Already live or starting: a second STREAM_CREATE would make us lose
         * track of Discord's answer to the first. */
        pthread_mutex_unlock(&g_mtx);
        return 0;
    }
    g_req_cfg.width = width ? width : 1280;
    g_req_cfg.height = height ? height : 720;
    g_req_cfg.fps = fps ? fps : 30;
    g_req_cfg.bitrate = bitrate ? bitrate : 5000000;
    g_req_cfg.audio_bps = 128000;
    g_want_stream = 1;
    g_want_stop = 0;
    g_stream_retry_cnt = 0;
    g_connect_timeout_ms = 0;
    g_timeout_retried = 0;
    pthread_mutex_unlock(&g_mtx);
    return 0;
}

extern "C" void stream_gw_set_controller_focus(uint32_t app_id) {
    g_ctrl_app.store(app_id);
}

extern "C" void stream_gw_set_user_logged_in(int logged_in) {
    if (g_user_away.exchange(logged_in ? 0 : 1) != (logged_in ? 0 : 1))
        slog("[presence] PS5 user logged %s\n", logged_in ? "in" : "out (rest mode?) -> no game shown");
}

extern "C" void stream_gw_set_home_stream(int on) {
    g_home_stream.store(on ? 1 : 0);
    slog("[stream] Home screen streaming %s\n", on ? "on" : "off");
}

extern "C" int stream_gw_get_home_stream(void) {
    return g_home_stream.load();
}

extern "C" void stream_gw_request_stop(void) {
    pthread_mutex_lock(&g_mtx);
    g_want_stop = 1;
    g_stream_retry_cnt = 0;
    g_connect_timeout_ms = 0; /* the user stopped: don't restart a timed-out start */
    g_timeout_retried = 0;
    g_stream_stop.store(1);
    if (g_st.state == STREAM_STATE_LIVE || g_st.state == STREAM_STATE_CONNECTING)
        g_st.state = STREAM_STATE_STOPPING;
    pthread_mutex_unlock(&g_mtx);
}

extern "C" void stream_gw_get_status(stream_status_t *out) {
    uint64_t now = now_ms();
    pthread_mutex_lock(&g_mtx);
    *out = g_st;
    out->vc_bridge_ready = (g_vc_last_poll_ms != 0 && now >= g_vc_last_poll_ms &&
                            (now - g_vc_last_poll_ms) < 5000) ? 1 : 0;
    pthread_mutex_unlock(&g_mtx);
}

extern "C" void stream_gw_set_daemon_bridge(int dd_pid, uint64_t dd_cave) {
    pthread_mutex_lock(&g_mtx);
    g_dd_pid = dd_pid;
    g_dd_cave = dd_cave;
    if (dd_pid <= 0 || dd_cave == 0) {
        g_dd_last_sc_seq = 0;
        g_dd_last_ssu_seq = 0;
    }
    pthread_mutex_unlock(&g_mtx);
    slog("[bridge] daemon bridge %s (pid=%d cave=%#lx)\n",
         (dd_pid > 0 && dd_cave) ? "ARMED" : "CLEARED", dd_pid, (unsigned long)dd_cave);
}

extern "C" int stream_gw_get_channels_json(char *out, size_t cap) {
    if (!out || cap < 16) return -1;
    json j = {{"guilds", json::array()}};
    pthread_mutex_lock(&g_mtx);
    for (const auto &g : g_guilds) {
        json jg = {{"id", g.id}, {"name", g.name}, {"channels", json::array()}};
        for (const auto &c : g.channels) {
            jg["channels"].push_back({{"id", c.id}, {"name", c.name}, {"cat", c.cat_name}});
        }
        j["guilds"].push_back(std::move(jg));
    }
    pthread_mutex_unlock(&g_mtx);
    std::string s = j.dump();
    if (s.size() >= cap) return -1;
    memcpy(out, s.c_str(), s.size() + 1);
    return (int)s.size();
}

extern "C" uint32_t stream_gw_request_vc_join(const char *guild_id, const char *channel_id) {
    if (!channel_id || !channel_id[0]) return 0;
    pthread_mutex_lock(&g_mtx);
    g_vc_cmd_seq++;
    g_vc_cmd_action = "join";
    g_vc_cmd_guild = guild_id ? guild_id : "";
    g_vc_cmd_channel = channel_id;
    uint32_t seq = g_vc_cmd_seq;
    pthread_mutex_unlock(&g_mtx);
    slog("[vc] web join queued seq=%u guild=%s chan=%s\n", seq, guild_id ? guild_id : "", channel_id);
    return seq;
}

extern "C" uint32_t stream_gw_request_vc_leave(void) {
    pthread_mutex_lock(&g_mtx);
    g_vc_cmd_seq++;
    g_vc_cmd_action = "leave";
    g_vc_cmd_guild.clear();
    g_vc_cmd_channel.clear();
    uint32_t seq = g_vc_cmd_seq;
    pthread_mutex_unlock(&g_mtx);
    slog("[vc] web leave queued seq=%u\n", seq);
    return seq;
}

extern "C" int stream_gw_get_vc_cmd_json(char *out, size_t cap) {
    if (!out || cap < 16) return -1;
    uint64_t now = now_ms();
    pthread_mutex_lock(&g_mtx);
    g_vc_last_poll_ms = now;
    json j = {
        {"seq", g_vc_cmd_seq},
        {"action", g_vc_cmd_action},
        {"guild_id", g_vc_cmd_guild},
        {"channel_id", g_vc_cmd_channel}
    };
    pthread_mutex_unlock(&g_mtx);
    std::string s = j.dump();
    if (s.size() >= cap) return -1;
    memcpy(out, s.c_str(), s.size() + 1);
    return (int)s.size();
}

extern "C" void stream_gw_ack_vc_cmd(uint32_t seq, int ok, const char *err) {
    pthread_mutex_lock(&g_mtx);
    if (seq == g_vc_cmd_seq) {
        g_vc_cmd_action.clear();
        g_vc_cmd_guild.clear();
        g_vc_cmd_channel.clear();
    }
    if (ok) {
        g_st.last_error[0] = '\0';
    } else if (err && err[0]) {
        snprintf(g_st.last_error, sizeof(g_st.last_error), "Voice action failed: %s", err);
    }
    pthread_mutex_unlock(&g_mtx);
    slog("[vc] ShellUI ack seq=%u ok=%d%s%s\n", seq, ok, (err && err[0]) ? " err=" : "", (err && err[0]) ? err : "");
}

extern "C" int stream_gw_get_chat_toasts_json(char *out, size_t cap) {
    if (!out || cap < 4) return -1;
    uint64_t now = now_ms();
    json arr = json::array();
    pthread_mutex_lock(&g_mtx);
    auto it = g_chat_toasts.begin();
    while (it != g_chat_toasts.end()) {
        if (now > it->ts_ms && (now - it->ts_ms) > 8000ULL) {
            it = g_chat_toasts.erase(it);
        } else {
            arr.push_back({
                {"id", it->id},
                {"author", it->author},
                {"avatar", it->avatar},
                {"text", it->text},
                {"dm", it->dm ? true : false}
            });
            ++it;
        }
    }
    pthread_mutex_unlock(&g_mtx);
    std::string s = arr.dump();
    if (s.size() >= cap) {
        if (cap >= 3) { out[0] = '['; out[1] = ']'; out[2] = '\0'; return 2; }
        return -1;
    }
    memcpy(out, s.c_str(), s.size() + 1);
    return (int)s.size();
}
