#include "stream_avcap.h"
#include "stream_log.h"

#include <opus/opus.h>
#include <ps5/kernel.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

extern int sceKernelLoadStartModule(const char *path, size_t args, const void *argp,
                                    uint32_t flags, const void *opts, int *res);

typedef int (*fn_init_t)(void);
typedef int (*fn_term_t)(void);
typedef int (*fn_get_support_t)(void *info32);
typedef int (*fn_get_vout_mode_t)(uint32_t *mode);
typedef int (*fn_query_mem_t)(const void *q90, uint64_t *size_a, uint64_t *size_b);
typedef int (*fn_alloc_mem_t)(uint64_t size_a, uint64_t size_b, void *out_a, void *out_b);
typedef int (*fn_free_mem_t)(void *a, void *b);
typedef int (*fn_open_video_t)(uint64_t *handle, const void *block, uint32_t flags);
typedef int (*fn_open_audio_t)(uint64_t *handle, const void *params, uint32_t flags);
typedef int (*fn_start_t)(uint64_t handle);
typedef int (*fn_stop_t)(uint64_t handle);
typedef int (*fn_close_t)(uint64_t handle);
typedef int (*fn_get_non_vcl_t)(uint64_t handle, void *out1a8);
typedef int (*fn_get_non_vcl2_t)(const void *req28, void *out1a8);
typedef int (*fn_read_video_t)(uint64_t handle, void *buf, uint64_t cap, void *info70, int flags);
typedef int (*fn_read_audio_t)(uint64_t handle, void *buf, uint64_t cap, void *info10, int flags);
typedef int (*fn_req_keyframe_t)(uint64_t handle);

typedef int (*fn_ra_slot_t)(uint32_t fid, uint32_t *slot, uint32_t *x);
typedef int (*fn_ra_change_state_t)(uint32_t fid, const char *state, uint32_t arg3, uint32_t pid);
typedef int (*fn_ra_set_cb_t)(int id, void (*cb)(int, int, void *), void *ud);
typedef int (*fn_ra_is_exec_t)(int id, const char *state);

#define RA_FID_SCREEN_SHARE  165u /* 0xa5: SCE_RESOURCE_ARBITRATOR_FEATURE_ID_SCREEN_SHARE */
#define RA_FID_REMOTEPLAY_4K 182u /* 0xb6: Remote Play 4K tap (scaninType=3 for 1440p/4K) */

static struct {
    int loaded;
    int is_1360;
    fn_init_t          Initialize;
    fn_term_t          Terminate;
    fn_get_support_t   GetSupportInformation;
    fn_get_vout_mode_t GetVideoOutMode;
    fn_query_mem_t     QueryVideoEncoderMemorySize;
    fn_alloc_mem_t     AllocateVideoEncoderMemory;
    fn_free_mem_t      FreeEncoderVideoMemory;
    fn_open_video_t    OpenVideo;
    fn_open_audio_t    OpenAudio;
    fn_start_t         Start;
    fn_stop_t          Stop;
    fn_close_t         Close;
    fn_get_non_vcl_t   GetNonVclNalUnitStream;
    fn_get_non_vcl2_t  GetNonVclNalUnitStream2;
    fn_read_video_t    ReadVideo;
    fn_read_audio_t    ReadAudio;
    fn_req_keyframe_t  RequestKeyFrame;
    fn_ra_slot_t         ra_slot;
    fn_ra_change_state_t ra_change_state;
    fn_ra_set_cb_t       ra_set_cb;
    fn_ra_is_exec_t      ra_is_exec;
} g_av;

/* ResourceArbitrator async callback state for RA_FID_REMOTEPLAY_4K (0xb6).
 * Callback registration belongs to the process lifetime, not each capture. */
static int        g_ra4k_registered = 0;
static atomic_int g_ra4k_event      = 0;
static atomic_int g_ra4k_want_run   = 0;

static atomic_int g_ra4k_other_events = 0;

static void ra4k_callback(int id, int event, void *info) {
    if (id == (int)RA_FID_REMOTEPLAY_4K && event != 1 &&
        atomic_fetch_add(&g_ra4k_other_events, 1) < 20) {
        /* Not a reply to our own state change: the arbitrator telling us
         * something, e.g. another feature (the PS5's recording) wanting room. */
        slog("[avcap] RA 0xb6 callback event %d (info %s)\n", event, info ? "set" : "none");
    }
    if (id != (int)RA_FID_REMOTEPLAY_4K || event != 1 || !info) return;
    const uint8_t *res = (const uint8_t *)info;
    uint32_t count = 0;
    memcpy(&count, res + 4, sizeof(count));
    if (count > 5) return;
    const char *want = atomic_load(&g_ra4k_want_run) ? "RUNNING" : "STOP";
    for (uint32_t i = 0; i < count; i++) {
        if (strncmp((const char *)res + 0x18 + i * 0x20, want, 0x20) == 0) {
            atomic_store(&g_ra4k_event, res[0] == 1 ? 1 : -1);
            return;
        }
    }
}

static int ra4k_wait(void) {
    for (unsigned i = 0; i < 3000; i++) {
        int ev = atomic_load(&g_ra4k_event);
        if (ev) return ev > 0 ? 0 : (int)0x81950008;
        usleep(5000);
    }
    return (int)0x81950008;
}

/* The PS5's own video recording, as the arbitrator names it in
 * /system/priv/resource_arbitrator_ro/ra-config.json. */
#define RA_FID_RECORDING_2K 110u /* vcn 20, scaninType 1 */
#define RA_FID_RECORDING_4K 130u /* vcn 70, scaninType 3 */

/* Read-only: would the arbitrator let the PS5's recording run right now? With a
 * 4K Go Live the PS5 says "the game is not being recorded", even with clips set
 * to 1080p, though 70 + 20 fits the encoder budget of 100. These answers tell a
 * budget/priority limit apart from a capture-input (scan-in) one. */
void stream_avcap_log_recording_room(const char *when) {
    if (!g_av.ra_is_exec) return;
    int r2 = g_av.ra_is_exec((int)RA_FID_RECORDING_2K, "RUNNING");
    int r4 = g_av.ra_is_exec((int)RA_FID_RECORDING_4K, "RUNNING");
    slog("[avcap] RA %s: PS5 recording 1080p (110) executable=%d, 4K (130) executable=%d\n",
         when, r2, r4);
}

static int ra4k_acquire(void) {
    if (!g_av.ra_set_cb || !g_av.ra_is_exec || !g_av.ra_change_state) {
        slog("[avcap] RA 0xb6 symbols missing\n");
        return -1;
    }
    if (!g_ra4k_registered) {
        int rc = g_av.ra_set_cb((int)RA_FID_REMOTEPLAY_4K, ra4k_callback, NULL);
        slog("[avcap] RA 0xb6 SetCallback -> %#x\n", rc);
        if (rc < 0) return rc;
        g_ra4k_registered = 1;
    }
    stream_avcap_log_recording_room("before the 4K capture");
    int ex = g_av.ra_is_exec((int)RA_FID_REMOTEPLAY_4K, "RUNNING");
    slog("[avcap] RA 0xb6 IsExecutable(RUNNING) -> %d\n", ex);
    if (ex != 1) return ex < 0 ? ex : (int)0x81950008;

    atomic_store(&g_ra4k_want_run, 1);
    atomic_store(&g_ra4k_event, 0);
    int rc = g_av.ra_change_state(RA_FID_REMOTEPLAY_4K, "RUNNING", 0, (uint32_t)getpid());
    slog("[avcap] RA 0xb6 ChangeState(RUNNING) -> %#x\n", rc);
    if (rc < 0) return rc;
    rc = ra4k_wait();
    slog("[avcap] RA 0xb6 RUNNING wait -> %#x\n", rc);
    if (rc < 0) {
        atomic_store(&g_ra4k_want_run, 0);
        atomic_store(&g_ra4k_event, 0);
        if (g_av.ra_change_state(RA_FID_REMOTEPLAY_4K, "STOP", 0, (uint32_t)getpid()) >= 0)
            ra4k_wait();
        return rc;
    }
    stream_avcap_log_recording_room("with the 4K capture");
    return 0;
}

static void ra4k_release(void) {
    if (!g_av.ra_change_state) return;
    atomic_store(&g_ra4k_want_run, 0);
    atomic_store(&g_ra4k_event, 0);
    int rc = g_av.ra_change_state(RA_FID_REMOTEPLAY_4K, "STOP", 0, (uint32_t)getpid());
    if (rc >= 0) rc = ra4k_wait();
    slog("[avcap] RA 0xb6 STOP -> %#x\n", rc);
}

struct stream_avcap {
    stream_avcap_cfg_t cfg;
    uint64_t vh;
    uint64_t ah;
    int v_started;
    int a_started;
    int av_inited;
    int ra_started;
    int use_rp4k;
    int have_enc_mem;
    uint32_t v_frames;
    uint8_t enc_mem[0x50];

    /* Cached SPS / PPS (raw NAL bytes without start code) */
    uint8_t sps[0x80];
    size_t  sps_len;
    uint8_t pps[0x80];
    size_t  pps_len;

    /* Aligned read buffers */
    uint8_t *vbuf;
    size_t   vcap;
    uint8_t *abuf;
    size_t   acap;

    /* 48kHz stereo float32 ring -> 960-sample Opus frames */
    float pcm_ring[4096 * 2];
    size_t pcm_frames;
    OpusEncoder *opus;

    /* SceAvCapture's own Opus encoder (OpenAudio format 2) */
    int server_opus;        /* ah delivers Opus packets */
    int server_opus_failed; /* format 2 rejected or not Opus: use PCM + libopus */
    int server_opus_logged;

    /* ReadVideo answers 0x81950002 ("nothing to read yet") seen this session */
    uint32_t nothing_episodes;
    uint64_t nothing_reads;
};

static inline void put32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static inline void put64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }
static inline uint64_t get64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }

int stream_avcap_global_init(void) {
    if (g_av.loaded) return 0;

    uint32_t fw_raw = kernel_get_fw_version();
    uint32_t fw_hi = (fw_raw >> 16) & 0xffff;
    g_av.is_1360 = (fw_hi >= 0x1340);
    slog("[avcap] fw=%#x is_1360=%d pid=%d\n", fw_raw, g_av.is_1360, (int)getpid());

    int res = 0;
    pid_t me = getpid();
    sceKernelLoadStartModule("/system/common/lib/libSceLibcInternal.sprx", 0, NULL, 0, NULL, &res);
    sceKernelLoadStartModule("/system/common/lib/libSceIpmi.sprx", 0, NULL, 0, NULL, &res);
    sceKernelLoadStartModule("/system/common/lib/libSceAvSetting.sprx", 0, NULL, 0, NULL, &res);
    int h_ra = sceKernelLoadStartModule("/system/common/lib/libSceResourceArbitrator.sprx", 0, NULL, 0, NULL, &res);
    if (h_ra >= 0) {
        g_av.ra_slot         = (fn_ra_slot_t)kernel_dynlib_resolve(me, (uint32_t)h_ra, "rMJnXXj6GIo");
        g_av.ra_change_state = (fn_ra_change_state_t)kernel_dynlib_resolve(me, (uint32_t)h_ra, "CYjfezkWcaE");
        g_av.ra_set_cb       = (fn_ra_set_cb_t)kernel_dynlib_resolve(me, (uint32_t)h_ra, "kJvjeet+f9I");
        g_av.ra_is_exec      = (fn_ra_is_exec_t)kernel_dynlib_resolve(me, (uint32_t)h_ra, "3iZXcGeRgJk");
    }

    int h = sceKernelLoadStartModule("/system/common/lib/libSceAvcap2.sprx", 0, NULL, 0, NULL, &res);
    if (h < 0) {
        slog("[avcap] LoadStart libSceAvcap2.sprx failed: %#x\n", h);
        return -1;
    }

    #define R(field, nid) do { \
        g_av.field = (void *)kernel_dynlib_resolve(me, (uint32_t)h, nid); \
        if (!g_av.field) { slog("[avcap] FAIL resolve %s (%s)\n", #field, nid); return -1; } \
    } while (0)

    R(Initialize,                  "svzPXluOz8U");
    R(Terminate,                   "gojqghDU+1Y");
    R(GetSupportInformation,       "RW88AiwmL+Y");
    R(GetVideoOutMode,             "DHFDHdKAr9U");
    R(QueryVideoEncoderMemorySize, "Dht3tcbRoEY");
    R(AllocateVideoEncoderMemory,  "CYgd06bO5q0");
    R(FreeEncoderVideoMemory,      "96UQhNnBlxc");
    R(OpenVideo,                   "4jwUgirLFrA");
    R(OpenAudio,                   "3nHpE7Dp5SE");
    R(Start,                       "8CGNCwBsItI");
    R(Stop,                        "Z5dKK0xnQ8g");
    R(Close,                       "tR7gPe1i8hw");
    R(GetNonVclNalUnitStream,      "NeKlrUv+lbY");
    R(GetNonVclNalUnitStream2,     "VAFgNc0Pfp8");
    R(ReadVideo,                   "pN0hIQZsMzc");
    R(ReadAudio,                   "WhsHggqdwcg");
    R(RequestKeyFrame,             "YaXDckFygvw");
    #undef R

    g_av.loaded = 1;
    slog("[avcap] resolved all libSceAvcap2 + ResourceArbitrator NIDs\n");
    return 0;
}

static int open_audio(stream_avcap_t *c);

stream_avcap_t *stream_avcap_open(const stream_avcap_cfg_t *cfg) {
    if (!g_av.loaded && stream_avcap_global_init() != 0) return NULL;

    stream_avcap_t *c = calloc(1, sizeof(*c));
    if (!c) return NULL;
    c->cfg = *cfg;

    const int delta = g_av.is_1360 ? 8 : 0;
    /* 3=1280x720, 4=1920x1080, 5=2560x1440, 6=3840x2160 */
    const uint32_t res_code = (cfg->height >= 2160) ? 6u :
                              ((cfg->height >= 1440) ? 5u :
                               ((cfg->height >= 1080) ? 4u : 3u));
    const uint32_t fps_code = (cfg->fps >= 60) ? 1u : 0u;      /* 0=30fps, 1=60fps */
    const uint32_t fps_num  = (cfg->fps >= 60) ? 60u : 30u;
    const uint32_t bitrate  = cfg->bitrate ? cfg->bitrate : 5000000u;
    c->use_rp4k = (res_code >= 5u);

    int rc = g_av.Initialize();
    if (rc < 0) {
        slog("[avcap] Initialize failed: %#x\n", rc);
        goto fail;
    }
    c->av_inited = 1;

    uint32_t vout_mode = 0;
    rc = g_av.GetVideoOutMode(&vout_mode);
    if (rc < 0) {
        slog("[avcap] GetVideoOutMode failed: %#x\n", rc);
        goto fail;
    }

    uint32_t vsource = 0;
    uint32_t per_frame = (uint32_t)(((uint64_t)bitrate * 1001ULL) / ((uint64_t)fps_num * 1000ULL));

    if (c->use_rp4k) {
        /* 1440p / 4K path: acquire Remote Play 4K resource (RA 0xb6, scaninType=3)
         * and open profile 2 (Remote Play) with self-allocated encoder memory. */
        rc = ra4k_acquire();
        if (rc < 0) {
            slog("[avcap] RA 0xb6 acquire failed: %#x (is Remote Play active?)\n", rc);
            goto fail;
        }
        c->ra_started = 1;

        uint8_t blk[0x300];
        memset(blk, 0, sizeof(blk));
        const uint32_t sizes[][2] = {
            {0x000, (uint32_t)(0x2e0 + delta)}, {0x008, 0x28},
            {0x030, 0x58}, {0x038, 0x18}, {0x050, 0x10}, {0x060, 0x18},
            {0x088, 0x30}, {0x0b8, (uint32_t)(0xe0 + delta)},
            {0x0c0, 0x20}, {0x0e0, 0x20}, {0x100, 0x20}, {0x120, 0x18},
            {(uint32_t)(0x1e8 + delta), 0xf8},
            {(uint32_t)(0x1f0 + delta), 0x28},
            {(uint32_t)(0x218 + delta), 0x88},
            {(uint32_t)(0x2a8 + delta), 0x10},
            {(uint32_t)(0x2b8 + delta), 0x10},
        };
        for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++)
            put32(blk + sizes[i][0], sizes[i][1]);

        put32(blk + 0x014, 2); /* profile 2 = Remote Play */
        put32(blk + 0x018, res_code);
        put32(blk + 0x01c, fps_code);
        put32(blk + 0x024, 0); /* codec 0 = H.264 / AVC */
        put32(blk + 0x028, RA_FID_REMOTEPLAY_4K);

        put32(blk + 0x040, 1);
        put32(blk + 0x044, 245760u / fps_num / 60u);
        put32(blk + 0x048, 1);
        put32(blk + 0x04c, 1400u * 8u);
        put32(blk + 0x058, 1);
        put32(blk + 0x05c, (cfg->height >= 2160) ? 4u : 9u);
        put32(blk + 0x068, 1);

        put32(blk + 0x0c8, (uint32_t)((float)bitrate / 1.12f));
        put32(blk + 0x0cc, bitrate);
        put32(blk + 0x0d0, per_frame);
        put32(blk + 0x0d4, 35u);
        put32(blk + 0x0d8, 0x33u);
        put32(blk + 0x108, 1);
        put32(blk + 0x10c, per_frame >> 3);
        put32(blk + 0x128, 1);
        put32(blk + 0x12c, 25u);

        put32(blk + 0x208 + delta, cfg->width);
        put32(blk + 0x20c + delta, cfg->height);
        memset(blk + 0x218 + delta + 8, 0xff, 0x80);
        put32(blk + 0x2a0 + delta, vout_mode);
        vsource = 2u;
        put32(blk + 0x2a4 + delta, vsource);
        put32(blk + 0x2b0 + delta, 1);
        blk[0x2b4 + delta] = 1;
        blk[0x2c0 + delta] = 1;
        put32(blk + 0x2c4 + delta, 110u);

        rc = g_av.OpenVideo(&c->vh, blk, 0);
        if (rc < 0) {
            slog("[avcap] OpenVideo(RP4K %ux%u@%u %u bps mode=%#x) failed: %#x\n",
                 cfg->width, cfg->height, fps_num, bitrate, vout_mode, rc);
            goto fail;
        }

        uint8_t nout[0x1a8] = {0};
        put32(nout + 0x00, sizeof(nout));
        rc = g_av.GetNonVclNalUnitStream(c->vh, nout);
        if (rc >= 0) {
            uint64_t sl = get64(nout + 0x10);
            uint64_t pl = get64(nout + 0x98);
            if (sl > 0 && sl <= sizeof(c->sps)) {
                memcpy(c->sps, nout + 0x18, (size_t)sl);
                c->sps_len = (size_t)sl;
            }
            if (pl > 0 && pl <= sizeof(c->pps)) {
                memcpy(c->pps, nout + 0xa0, (size_t)pl);
                c->pps_len = (size_t)pl;
            }
            slog("[avcap] RP4K SPS=%zu B PPS=%zu B\n", c->sps_len, c->pps_len);
            size_t i = 0;
            while (i < c->sps_len && c->sps[i] == 0) i++;
            if (i < c->sps_len && c->sps[i] == 1) i++;
            if (i + 3 < c->sps_len && (c->sps[i] & 0x1f) == 7)
                slog("[avcap] H.264 profile=%u constraints=%#x level=%u\n",
                     c->sps[i + 1], c->sps[i + 2], c->sps[i + 3]);
        } else {
            slog("[avcap] GetNonVclNalUnitStream(RP4K) failed: %#x\n", rc);
        }
    } else {
        stream_avcap_log_recording_room("before the 1080p capture");
        if (g_av.ra_change_state) {
            int crc = g_av.ra_change_state(RA_FID_SCREEN_SHARE, "RUNNING", 0, (uint32_t)getpid());
            slog("[avcap] RA ChangeState(165, RUNNING) -> %#x\n", crc);
            if (crc >= 0) c->ra_started = 1;
        }
        stream_avcap_log_recording_room("with the 1080p capture");
        if (g_av.ra_slot) {
            uint32_t slot = 0xffffffffu, x = 0;
            int srs = g_av.ra_slot(RA_FID_SCREEN_SHARE, &slot, &x);
            slog("[avcap] RA slot(165) -> rc=%#x slot=%#x\n", srs, slot);
        }

        /* Fetch SPS/PPS */
        uint8_t nreq[0x28] = {0}, nout[0x1a8] = {0};
        put64(nreq + 0x00, 0x28);
        put32(nreq + 0x08, 0);
        put32(nreq + 0x0c, 5); /* profile 5 = ShareScreen */
        put32(nreq + 0x10, res_code);
        put32(nreq + 0x14, fps_code);
        put32(nreq + 0x1c, 0); /* codec 0 = H.264 */
        put32(nreq + 0x20, RA_FID_SCREEN_SHARE);
        rc = g_av.GetNonVclNalUnitStream2(nreq, nout);
        if (rc >= 0) {
            uint64_t sl = get64(nout + 0x10);
            uint64_t pl = get64(nout + 0x98);
            if (sl > 0 && sl <= sizeof(c->sps)) {
                memcpy(c->sps, nout + 0x18, (size_t)sl);
                c->sps_len = (size_t)sl;
            }
            if (pl > 0 && pl <= sizeof(c->pps)) {
                memcpy(c->pps, nout + 0xa0, (size_t)pl);
                c->pps_len = (size_t)pl;
            }
            slog("[avcap] SPS=%zu B PPS=%zu B\n", c->sps_len, c->pps_len);
            /* Skip the Annex B start code, then log profile_idc, constraint flags
             * and level_idc: viewers whose decoder can't handle the profile get
             * audio but no picture. */
            size_t i = 0;
            while (i < c->sps_len && c->sps[i] == 0) i++;
            if (i < c->sps_len && c->sps[i] == 1) i++;
            if (i + 3 < c->sps_len && (c->sps[i] & 0x1f) == 7)
                slog("[avcap] H.264 profile=%u constraints=%#x level=%u\n",
                     c->sps[i + 1], c->sps[i + 2], c->sps[i + 3]);
        }

        /* Query & allocate encoder memory */
        uint8_t q[0x90];
        memset(q, 0, sizeof(q));
        put64(q + 0x00, 0x90);
        put64(q + 0x08, 0x28);
        put32(q + 0x10, 0);
        put32(q + 0x14, 5);
        put32(q + 0x18, res_code);
        put32(q + 0x1c, fps_code);
        put32(q + 0x24, 0);
        put32(q + 0x28, RA_FID_SCREEN_SHARE);
        put64(q + 0x30, 0x58);
        put64(q + 0x38, 0x18);
        put64(q + 0x50, 0x10);
        q[0x58] = 1;
        put32(q + 0x5c, 9);
        put64(q + 0x60, 0x18);
        q[0x68] = 1;
        put32(q + 0x6c, 0xdc);

        uint64_t size_a = 0, size_b = 0;
        rc = g_av.QueryVideoEncoderMemorySize(q, &size_a, &size_b);
        if (rc < 0 || size_a == 0) {
            slog("[avcap] QueryVideoEncoderMemorySize failed: %#x\n", rc);
            goto fail;
        }

        put64(c->enc_mem + 0x00, 0x50);
        put32(c->enc_mem + 0x08, 1);
        rc = g_av.AllocateVideoEncoderMemory(size_a, size_b, c->enc_mem + 0x10, c->enc_mem + 0x30);
        if (rc < 0) {
            slog("[avcap] AllocateVideoEncoderMemory failed: %#x\n", rc);
            goto fail;
        }
        c->have_enc_mem = 1;

        /* OpenVideo */
        uint8_t blk[0x300];
        memset(blk, 0, sizeof(blk));
        put64(blk + 0x000, (uint64_t)(0x2e0 + delta));
        put64(blk + 0x008, 0x28);
        put32(blk + 0x010, 0);
        put32(blk + 0x014, 5);
        put32(blk + 0x018, res_code);
        put32(blk + 0x01c, fps_code);
        put32(blk + 0x024, 0);
        put32(blk + 0x028, RA_FID_SCREEN_SHARE);

        put64(blk + 0x030, 0x58);
        put64(blk + 0x038, 0x18);
        put64(blk + 0x050, 0x10);
        blk[0x058] = 1;
        put32(blk + 0x05c, 9);
        put64(blk + 0x060, 0x18);
        blk[0x068] = 1;
        put32(blk + 0x06c, 0xdc);

        put64(blk + 0x088, 0x30);
        put32(blk + 0x090, 0xdc);

        put64(blk + 0x0b8, (uint64_t)(0xe0 + delta));
        put64(blk + 0x0c0, 0x20);
        put32(blk + 0x0c8, bitrate);
        put32(blk + 0x0cc, bitrate);
        put32(blk + 0x0d0, per_frame);
        put32(blk + 0x0d4, 0x23);
        put32(blk + 0x0d8, 0x33);
        put64(blk + 0x100, 0x20);
        blk[0x108] = 0;
        put32(blk + 0x10c, per_frame >> 3);

        memcpy(blk + 0x198 + delta, c->enc_mem, 0x50);
        put64(blk + 0x1e8 + delta, 8);
        put32(blk + 0x2a0 + delta, vout_mode);
        /* Video source: 1/5/7 capture the game layer only (system UI is black);
         * the next value (2/6/8) captures the whole screen, Home included. */
        vsource = (vout_mode & 1) ? 5u : ((vout_mode & 2) ? 7u : 1u);
        if (cfg->full_screen) vsource++;
        put32(blk + 0x2a4 + delta, vsource);
        blk[0x2b4 + delta] = 1;

        rc = g_av.OpenVideo(&c->vh, blk, 0);
        if (rc < 0) {
            slog("[avcap] OpenVideo(%ux%u@%u %u bps) failed: %#x\n",
                 cfg->width, cfg->height, fps_num, bitrate, rc);
            goto fail;
        }
    }
    rc = g_av.Start(c->vh);
    if (rc < 0) {
        slog("[avcap] Start(video) failed: %#x\n", rc);
        goto fail;
    }
    c->v_started = 1;
    g_av.RequestKeyFrame(c->vh);

    rc = open_audio(c);
    if (rc < 0)
        slog("[avcap] audio capture not available yet: %#x (retrying while live)\n", rc);

    c->vcap = (res_code >= 5) ? 0x300000 : 0x17e800; /* largest encoded frame */
    c->vbuf = aligned_alloc(64, c->vcap);
    c->acap = 0x2000;
    c->abuf = aligned_alloc(64, c->acap);
    if (!c->vbuf || !c->abuf) goto fail;

    slog("[avcap] opened %ux%u@%u %u bps source=%u (vh=%#lx ah=%#lx opus=%p)\n",
         cfg->width, cfg->height, fps_num, bitrate, vsource,
         (unsigned long)c->vh, (unsigned long)c->ah, (void *)c->opus);
    return c;

fail:
    stream_avcap_close(c);
    return NULL;
}

#define AVCAP_ERR_BUSY ((int)0x81950008)
#define AVCAP_AUDIO_PCM  0u /* 48 kHz stereo float32 PCM */
#define AVCAP_AUDIO_OPUS 2u /* SceAvCapture encodes Opus: 48 kHz stereo, 20 ms frames */

/* OpenAudio on profile 5 (share ring) or profile 2 (Remote Play 4K) + Start. */
static int open_audio_fmt(stream_avcap_t *c, uint32_t format, uint64_t *out_ah) {
    uint8_t ap[0x38] = {0};
    put64(ap + 0x00, 0x38);
    put64(ap + 0x08, 0x18);
    if (c->use_rp4k) {
        put32(ap + 0x10, 2); /* per-client audio device class */
        put32(ap + 0x14, 2); /* Remote Play system mix */
        put32(ap + 0x18, AVCAP_AUDIO_PCM);
        put32(ap + 0x1c, RA_FID_REMOTEPLAY_4K);
    } else {
        put32(ap + 0x10, 0);
        put32(ap + 0x14, 5);
        put32(ap + 0x18, format);
        if (format == AVCAP_AUDIO_OPUS) {
            put32(ap + 0x1c, RA_FID_SCREEN_SHARE); /* feature id for the encoder registration */
            put32(ap + 0x28, c->cfg.audio_bps ? c->cfg.audio_bps : 128000u);
            put32(ap + 0x30, 0);                   /* 960-sample frames */
        }
    }
    uint64_t ah = 0;
    int rc = g_av.OpenAudio(&ah, ap, 0);
    if (rc < 0) return rc;
    rc = g_av.Start(ah);
    if (rc < 0) {
        g_av.Close(ah);
        return rc;
    }
    *out_ah = ah;
    return 0;
}

/* Prefers SceAvCapture's Opus encoder and falls back to PCM + libopus.
 * On the Home screen OpenAudio returns 0x81950008 (busy) until a game runs. */
static int open_audio(stream_avcap_t *c) {
    uint64_t ah = 0;
    int rc;
    if (!c->use_rp4k && !c->server_opus_failed) {
        rc = open_audio_fmt(c, AVCAP_AUDIO_OPUS, &ah);
        if (rc == 0) {
            c->ah = ah;
            c->a_started = 1;
            c->server_opus = 1;
            slog("[avcap] audio: SceAvCapture Opus encoder (%u bps)\n",
                 c->cfg.audio_bps ? c->cfg.audio_bps : 128000u);
            return 0;
        }
        if (rc == AVCAP_ERR_BUSY) return rc; /* no game yet: retry Opus later */
        slog("[avcap] audio: Opus format rejected (%#x), using PCM + libopus\n", rc);
        c->server_opus_failed = 1;
    }
    rc = open_audio_fmt(c, AVCAP_AUDIO_PCM, &ah);
    if (rc < 0) return rc;
    c->ah = ah;
    c->a_started = 1;
    c->server_opus = 0;
    if (!c->opus) {
        int oerr = 0;
        c->opus = opus_encoder_create(48000, 2, OPUS_APPLICATION_AUDIO, &oerr);
        if (c->opus && oerr == OPUS_OK) {
            opus_encoder_ctl(c->opus, OPUS_SET_BITRATE(c->cfg.audio_bps ? (opus_int32)c->cfg.audio_bps : 128000));
            opus_encoder_ctl(c->opus, OPUS_SET_COMPLEXITY(5));
            opus_encoder_ctl(c->opus, OPUS_SET_SIGNAL(OPUS_SIGNAL_MUSIC));
        } else {
            slog("[avcap] opus_encoder_create failed: %d\n", oerr);
        }
    }
    return 0;
}

int stream_avcap_ensure_audio(stream_avcap_t *c) {
    if (!c) return 0;
    if (c->a_started) return 1;
    if (open_audio(c) < 0) return 0;
    slog("[avcap] audio capture opened\n");
    return 1;
}

void stream_avcap_close(stream_avcap_t *c) {
    if (!c) return;
    if (c->v_started && c->vh) g_av.Stop(c->vh);
    if (c->vh) g_av.Close(c->vh);
    if (c->a_started && c->ah) g_av.Stop(c->ah);
    if (c->ah) g_av.Close(c->ah);
    if (c->have_enc_mem) g_av.FreeEncoderVideoMemory(c->enc_mem + 0x10, c->enc_mem + 0x30);
    if (c->av_inited) g_av.Terminate();
    if (c->ra_started) {
        if (c->use_rp4k) {
            ra4k_release();
        } else if (g_av.ra_change_state) {
            g_av.ra_change_state(RA_FID_SCREEN_SHARE, "STOP", 0, (uint32_t)getpid());
        }
    }
    if (c->opus) opus_encoder_destroy(c->opus);
    free(c->vbuf);
    free(c->abuf);
    free(c);
}

void stream_avcap_request_keyframe(stream_avcap_t *c) {
    if (c && c->v_started && c->vh) {
        g_av.RequestKeyFrame(c->vh);
        c->v_frames = 0; /* the periodic keyframe counts from this one */
    }
}

static int starts_with_sps(const uint8_t *buf, size_t len) {
    if (len < 5) return 0;
    if (buf[0] == 0 && buf[1] == 0 && buf[2] == 0 && buf[3] == 1)
        return (buf[4] & 0x1f) == 7;
    if (buf[0] == 0 && buf[1] == 0 && buf[2] == 1)
        return (buf[3] & 0x1f) == 7;
    return 0;
}

#define AVCAP_NOTHING_YET     ((int)0x81950002)
#define AVCAP_NOTHING_WAIT_MS 2000u

static uint64_t mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

int stream_avcap_read_video(stream_avcap_t *c,
                            uint8_t *out, size_t out_cap,
                            int *is_keyframe, uint64_t *pts_us) {
    if (!c || !c->v_started) return -1;
    uint8_t info[0x70] = {0};
    int n = g_av.ReadVideo(c->vh, c->vbuf, c->vcap, info, 0 /* blocking */);
    /* 0x81950002 is "nothing to read yet", not the end of the capture. On 13.60 it
     * comes right after a keyframe request; the 1440p/4K (Remote Play) source asks
     * for one every 2 s and on every resume, so treating it as the game closing
     * reopened the capture every few seconds. Read again; give up only when nothing
     * else has come for AVCAP_NOTHING_WAIT_MS. */
    if (n == AVCAP_NOTHING_YET) {
        uint64_t t0 = mono_ms();
        uint32_t reads = 0;
        do {
            reads++;
            usleep(1000);
            memset(info, 0, sizeof(info));
            n = g_av.ReadVideo(c->vh, c->vbuf, c->vcap, info, 0);
        } while (n == AVCAP_NOTHING_YET && mono_ms() - t0 < AVCAP_NOTHING_WAIT_MS);
        c->nothing_episodes++;
        c->nothing_reads += reads;
        if (n == AVCAP_NOTHING_YET) {
            slog("[avcap] ReadVideo: only 0x81950002 for %u ms (%u reads), ending this capture\n",
                 AVCAP_NOTHING_WAIT_MS, reads);
            return n;
        }
        if (c->nothing_episodes <= 3 || (c->nothing_episodes % 100u) == 0)
            slog("[avcap] ReadVideo: nothing to read yet (0x81950002) x%u, then rc=%#x after %llu ms "
                 "(episode %u, %llu reads this capture)\n",
                 reads, (unsigned)n, (unsigned long long)(mono_ms() - t0),
                 c->nothing_episodes, (unsigned long long)c->nothing_reads);
    }
    if (n == (int)0x8195000e) {
        /* Privacy guard / blocked screen frame: skip without dying */
        return 0;
    }
    if (n < 0) return n;

    /* Remote Play's default config only emits an initial IDR, so request a
     * periodic keyframe in addition to RTCP PLI/FIR. Every 10 s, not 2: at 4K and
     * 9.8 Mbit/s an IDR measured 40-135 KB (~5x an average frame), so one every
     * 2 s cost a few % of the bitrate and queued the frames behind it for up to
     * ~100 ms on a ~10 Mbit/s link. A viewer that loses a frame asks for one with
     * PLI, and joining or a new DAVE key forces one. */
    if (c->use_rp4k) {
        uint32_t interval = (c->cfg.fps >= 60) ? 600u : 300u;
        if (++c->v_frames >= interval) {
            c->v_frames = 0;
            g_av.RequestKeyFrame(c->vh);
        }
    }

    /* Keyframe = the first slice NAL is IDR (type 5). The info flag at +0x14 is
     * not reliable: on the full-screen source it was set on every frame. */
    int key = 0;
    for (int i = 0; i + 3 < n; i++) {
        if (c->vbuf[i] == 0 && c->vbuf[i + 1] == 0 && c->vbuf[i + 2] == 1) {
            int t = c->vbuf[i + 3] & 0x1f;
            if (t == 5 || t == 1) { key = (t == 5); break; }
            i += 2;
        }
    }
    if (is_keyframe) *is_keyframe = key;
    if (pts_us) *pts_us = get64(info + 0x00);

    size_t pos = 0;
    if (key && !starts_with_sps(c->vbuf, (size_t)n) && c->sps_len > 0 && c->pps_len > 0) {
        static const uint8_t sc[4] = {0, 0, 0, 1};
        size_t hdr_need = 4 + c->sps_len + 4 + c->pps_len;
        if (hdr_need + (size_t)n <= out_cap) {
            memcpy(out + pos, sc, 4); pos += 4;
            memcpy(out + pos, c->sps, c->sps_len); pos += c->sps_len;
            memcpy(out + pos, sc, 4); pos += 4;
            memcpy(out + pos, c->pps, c->pps_len); pos += c->pps_len;
        }
    }
    if (pos + (size_t)n > out_cap) return -1;
    memcpy(out + pos, c->vbuf, (size_t)n);
    return (int)(pos + (size_t)n);
}

/* A SceAvCapture Opus packet must be one CELT-only frame (TOC config 16..31,
 * frame-count code 0). Anything else falls back to PCM + libopus. */
static int read_server_opus(stream_avcap_t *c, uint8_t *out, size_t out_cap) {
    uint8_t ainfo[0x10] = {0};
    int n = g_av.ReadAudio(c->ah, c->abuf, c->acap, ainfo, 0 /* blocking */);
    if (n < 0) return n;
    if (c->server_opus_logged < 3) {
        c->server_opus_logged++;
        slog("[avcap] opus pkt n=%d head=%02x %02x %02x %02x info=%016llx %016llx\n", n,
             n > 0 ? c->abuf[0] : 0, n > 1 ? c->abuf[1] : 0, n > 2 ? c->abuf[2] : 0, n > 3 ? c->abuf[3] : 0,
             (unsigned long long)get64(ainfo), (unsigned long long)get64(ainfo + 8));
    }
    int ok = (n > 0 && (size_t)n <= out_cap && n <= 1275 &&
              (c->abuf[0] >> 3) >= 16 && (c->abuf[0] & 3) == 0);
    if (!ok) {
        slog("[avcap] audio: SceAvCapture packet is not a single Opus frame (n=%d), using PCM + libopus\n", n);
        g_av.Stop(c->ah);
        g_av.Close(c->ah);
        c->ah = 0;
        c->a_started = 0;
        c->server_opus = 0;
        c->server_opus_failed = 1;
        return 0; /* the audio pump reopens via stream_avcap_ensure_audio */
    }
    memcpy(out, c->abuf, (size_t)n);
    return n;
}

int stream_avcap_read_audio_opus(stream_avcap_t *c,
                                 uint8_t *out, size_t out_cap) {
    if (!c || !c->a_started) return -1;
    if (c->server_opus) return read_server_opus(c, out, out_cap);
    if (!c->opus) return -1;

    while (c->pcm_frames < 960) {
        uint8_t ainfo[0x10] = {0};
        int n = g_av.ReadAudio(c->ah, c->abuf, c->acap, ainfo, 0 /* blocking */);
        if (n < 0) return n;
        size_t got_frames = (size_t)n / (2 * sizeof(float));
        if (c->pcm_frames + got_frames > 4096) {
            /* Drop oldest to avoid overflow */
            c->pcm_frames = 0;
        }
        memcpy(c->pcm_ring + c->pcm_frames * 2, c->abuf, got_frames * 2 * sizeof(float));
        c->pcm_frames += got_frames;
    }

    int enc = opus_encode_float(c->opus, c->pcm_ring, 960, out, (opus_int32)out_cap);
    c->pcm_frames -= 960;
    if (c->pcm_frames > 0) {
        memmove(c->pcm_ring, c->pcm_ring + 960 * 2, c->pcm_frames * 2 * sizeof(float));
    }
    return enc;
}
