#include "stream_avcap.h"
#include "stream_log.h"

#include <opus/opus.h>
#include <ps5/kernel.h>
#include <stdlib.h>
#include <string.h>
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
typedef int (*fn_get_non_vcl2_t)(const void *req28, void *out1a8);
typedef int (*fn_read_video_t)(uint64_t handle, void *buf, uint64_t cap, void *info70, int flags);
typedef int (*fn_read_audio_t)(uint64_t handle, void *buf, uint64_t cap, void *info10, int flags);
typedef int (*fn_req_keyframe_t)(uint64_t handle);

typedef int (*fn_ra_slot_t)(uint32_t fid, uint32_t *slot, uint32_t *x);
typedef int (*fn_ra_change_state_t)(uint32_t fid, const char *state, uint32_t arg3, uint32_t pid);

#define RA_FID_SCREEN_SHARE 165u /* 0xa5: SCE_RESOURCE_ARBITRATOR_FEATURE_ID_SCREEN_SHARE */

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
    fn_get_non_vcl2_t  GetNonVclNalUnitStream2;
    fn_read_video_t    ReadVideo;
    fn_read_audio_t    ReadAudio;
    fn_req_keyframe_t  RequestKeyFrame;
    fn_ra_slot_t         ra_slot;
    fn_ra_change_state_t ra_change_state;
} g_av;

struct stream_avcap {
    stream_avcap_cfg_t cfg;
    uint64_t vh;
    uint64_t ah;
    int v_started;
    int a_started;
    int av_inited;
    int ra_started;
    int have_enc_mem;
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
};

static inline void put32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static inline void put64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }
static inline uint32_t get32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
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
    const uint32_t res_code = (cfg->height >= 1080) ? 4u : 3u; /* 3=1280x720, 4=1920x1080 */
    const uint32_t fps_code = (cfg->fps >= 60) ? 1u : 0u;      /* 0=30fps, 1=60fps */
    const uint32_t fps_num  = (cfg->fps >= 60) ? 60u : 30u;
    const uint32_t bitrate  = cfg->bitrate ? cfg->bitrate : 5000000u;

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

    if (g_av.ra_change_state) {
        int crc = g_av.ra_change_state(RA_FID_SCREEN_SHARE, "RUNNING", 0, (uint32_t)getpid());
        slog("[avcap] RA ChangeState(165, RUNNING) -> %#x\n", crc);
        if (crc >= 0) c->ra_started = 1;
    }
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

    uint32_t per_frame = (uint32_t)(((uint64_t)bitrate * 1001ULL) / ((uint64_t)fps_num * 1000ULL));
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
    put32(blk + 0x2a4 + delta, (vout_mode & 1) ? 5 : ((vout_mode & 2) ? 7 : 1));
    blk[0x2b4 + delta] = 1;

    rc = g_av.OpenVideo(&c->vh, blk, 0);
    if (rc < 0) {
        slog("[avcap] OpenVideo(%ux%u@%u %u bps) failed: %#x\n",
             cfg->width, cfg->height, fps_num, bitrate, rc);
        goto fail;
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

    c->vcap = 0x17e800;
    c->vbuf = aligned_alloc(64, c->vcap);
    c->acap = 0x2000;
    c->abuf = aligned_alloc(64, c->acap);
    if (!c->vbuf || !c->abuf) goto fail;

    slog("[avcap] opened %ux%u@%u %u bps (vh=%#lx ah=%#lx opus=%p)\n",
         cfg->width, cfg->height, fps_num, bitrate,
         (unsigned long)c->vh, (unsigned long)c->ah, (void *)c->opus);
    return c;

fail:
    stream_avcap_close(c);
    return NULL;
}

/* OpenAudio: profile 5 (share ring), format 0 (48kHz stereo float32 PCM).
 * On the Home screen OpenAudio returns 0x81950008 (busy) until a game runs. */
static int open_audio(stream_avcap_t *c) {
    uint8_t ap[0x38] = {0};
    put64(ap + 0x00, 0x38);
    put64(ap + 0x08, 0x18);
    put32(ap + 0x10, 0);
    put32(ap + 0x14, 5);
    put32(ap + 0x18, 0);
    uint64_t ah = 0;
    int rc = g_av.OpenAudio(&ah, ap, 0);
    if (rc < 0) return rc;
    rc = g_av.Start(ah);
    if (rc < 0) {
        g_av.Close(ah);
        return rc;
    }
    c->ah = ah;
    c->a_started = 1;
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
    if (c->ra_started && g_av.ra_change_state) {
        g_av.ra_change_state(RA_FID_SCREEN_SHARE, "STOP", 0, (uint32_t)getpid());
    }
    if (c->opus) opus_encoder_destroy(c->opus);
    free(c->vbuf);
    free(c->abuf);
    free(c);
}

void stream_avcap_request_keyframe(stream_avcap_t *c) {
    if (c && c->v_started && c->vh) {
        g_av.RequestKeyFrame(c->vh);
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

int stream_avcap_read_video(stream_avcap_t *c,
                            uint8_t *out, size_t out_cap,
                            int *is_keyframe, uint64_t *pts_us) {
    if (!c || !c->v_started) return -1;
    uint8_t info[0x70] = {0};
    int n = g_av.ReadVideo(c->vh, c->vbuf, c->vcap, info, 0 /* blocking */);
    if (n == (int)0x8195000e) {
        /* Privacy guard / blocked screen frame: skip without dying */
        return 0;
    }
    if (n < 0) return n;

    int key = (get32(info + 0x14) != 0);
    if (!key && n >= 5 && c->vbuf[0] == 0 && c->vbuf[1] == 0 && c->vbuf[2] == 0 && c->vbuf[3] == 1) {
        if ((c->vbuf[4] & 0x1f) == 5) key = 1;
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

int stream_avcap_read_audio_opus(stream_avcap_t *c,
                                 uint8_t *out, size_t out_cap) {
    if (!c || !c->a_started || !c->opus) return -1;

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
