/* P0a probe for libSceAvcap2 (FW 13.20 & 13.60) — updated with NPXS40100 server internals.
 *
 * - Resolves display-owner feature_id via libSceResourceArbitrator NID rMJnXXj6GIo
 *   (does NOT skip feature_id 0, which appears while a game is running).
 * - Uses profile 5 (ShareScreen), H.264 (blk+0x24 = 0), 1280x720 @ 30fps.
 * - Writes proper Annex-B (00 00 00 01) SPS + PPS + 60 frames -> /data/discord_ng/probe_video.h264.
 * - Captures profile 5 (share ring) 48kHz float32 stereo PCM -> /data/discord_ng/probe_audio.pcm
 *   and logs float32 peak & non-zero sample count.
 */
#include <math.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <ps5/kernel.h>

extern int sceKernelLoadStartModule(const char *path, size_t args, const void *argp,
                                    uint32_t flags, const void *opts, int *res);

#define LOG_PATH   "/data/discord_ng/avcap2_probe.log"
#define VIDEO_PATH "/data/discord_ng/probe_video.h264"
#define AUDIO_PATH "/data/discord_ng/probe_audio.pcm"

static FILE *g_log = NULL;
static void plog(const char *fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    fputs(buf, stdout);
    fflush(stdout);
    if (g_log) { fputs(buf, g_log); fflush(g_log); }
}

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

typedef int (*fn_ra_get_list_t)(uint32_t ids[32]);
typedef int (*fn_ra_slot_t)(uint32_t fid, uint32_t *slot, uint32_t *x);
typedef int (*fn_ra_change_state_t)(uint32_t fid, const char *state, uint32_t arg3, uint32_t pid);

#define RA_FID_SCREEN_SHARE 165u /* 0xa5: SCE_RESOURCE_ARBITRATOR_FEATURE_ID_SCREEN_SHARE */

static struct {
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
} g_av;

static fn_ra_get_list_t     g_ra_get_list     = NULL;
static fn_ra_slot_t         g_ra_slot         = NULL;
static fn_ra_change_state_t g_ra_change_state = NULL;

static int resolve_all(void) {
    int res = 0;
    pid_t me = getpid();

    int h_libc = sceKernelLoadStartModule("/system/common/lib/libSceLibcInternal.sprx", 0, NULL, 0, NULL, &res);
    int h_ipmi = sceKernelLoadStartModule("/system/common/lib/libSceIpmi.sprx", 0, NULL, 0, NULL, &res);
    int h_avs  = sceKernelLoadStartModule("/system/common/lib/libSceAvSetting.sprx", 0, NULL, 0, NULL, &res);
    int h_ra   = sceKernelLoadStartModule("/system/common/lib/libSceResourceArbitrator.sprx", 0, NULL, 0, NULL, &res);
    plog("Preload: libc=%#x ipmi=%#x avs=%#x ra=%#x\n", h_libc, h_ipmi, h_avs, h_ra);
    if (h_ra >= 0) {
        g_ra_get_list     = (fn_ra_get_list_t)kernel_dynlib_resolve(me, (uint32_t)h_ra, "fBX+DBOwNis");
        g_ra_slot         = (fn_ra_slot_t)kernel_dynlib_resolve(me, (uint32_t)h_ra, "rMJnXXj6GIo");
        g_ra_change_state = (fn_ra_change_state_t)kernel_dynlib_resolve(me, (uint32_t)h_ra, "CYjfezkWcaE");
        plog("RA NIDs: GetList=%p slot=%p ChangeState=%p\n",
             (void *)g_ra_get_list, (void *)g_ra_slot, (void *)g_ra_change_state);
    }

    int h = sceKernelLoadStartModule("/system/common/lib/libSceAvcap2.sprx", 0, NULL, 0, NULL, &res);
    plog("LoadStart libSceAvcap2.sprx -> h=%#x res=%#x\n", h, res);
    if (h < 0) return -1;

    #define R(field, nid) do { \
        g_av.field = (void *)kernel_dynlib_resolve(me, (uint32_t)h, nid); \
        if (!g_av.field) { plog("FAIL resolve %s (%s)\n", #field, nid); return -1; } \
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
    plog("Resolved all 16 libSceAvcap2 NIDs OK\n");
    return 0;
}

static inline void put32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static inline void put64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }
static inline uint32_t get32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static inline uint64_t get64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }

int main(void) {
    mkdir("/data/discord_ng", 0700);
    g_log = fopen(LOG_PATH, "wb");

    uint32_t fw_raw = kernel_get_fw_version();
    uint32_t fw_hi = (fw_raw >> 16) & 0xffff;
    int is_1360 = (fw_hi >= 0x1360);
    const int delta = is_1360 ? 8 : 0;
    plog("avcap2-probe v2 starting (fw=%#x, is_1360=%d, pid=%d)\n", fw_raw, is_1360, (int)getpid());

    if (resolve_all() != 0) goto out;

    int rc = g_av.Initialize();
    plog("sceAvcap2Initialize -> %#x\n", rc);
    if (rc < 0) goto out;

    /* Log all 32 bytes of GetSupportInformation (+0x14 scan-in idle, +0x18 refresh blocked) */
    uint8_t sup[32] = {0};
    rc = g_av.GetSupportInformation(sup);
    plog("GetSupportInformation -> %#x (idle[+0x14]=%u uncap[+0x18]=%u)\n", rc, sup[0x14], sup[0x18]);
    plog("  sup[0..31]:");
    for (int i = 0; i < 32; i++) plog(" %02x", sup[i]);
    plog("\n");

    uint32_t vout_mode = 0;
    rc = g_av.GetVideoOutMode(&vout_mode);
    plog("GetVideoOutMode -> %#x (mode=%#x)\n", rc, vout_mode);

    /* Acquire SCREEN_SHARE (165 / 0xa5) display slot in ResourceArbitrator! */
    uint32_t feature_id = RA_FID_SCREEN_SHARE;
    int ra_started = 0;
    if (g_ra_change_state) {
        int crc = g_ra_change_state(feature_id, "RUNNING", 0, (uint32_t)getpid());
        plog("sceResourceArbitratorChangeState(%u, RUNNING, 0, %d) -> %#x\n",
             feature_id, (int)getpid(), crc);
        if (crc >= 0) ra_started = 1;
    }
    if (g_ra_slot) {
        uint32_t slot = 0xffffffffu, x = 0;
        int srs = g_ra_slot(feature_id, &slot, &x);
        plog("slotLookup(%u / %#x) -> rc=%#x slot=%#x x=%#x\n", feature_id, feature_id, srs, slot, x);
    }

    /* Sanity check: GetNonVclNalUnitStream2 (SPS/PPS) before OpenVideo */
    uint8_t nreq[0x28] = {0}, nout[0x1a8] = {0};
    put64(nreq + 0x00, 0x28);
    put32(nreq + 0x08, 0); /* device type 0 */
    put32(nreq + 0x0c, 5); /* profile 5 = ShareScreen */
    put32(nreq + 0x10, 3); /* 1280x720 */
    put32(nreq + 0x14, 0); /* 30fps */
    put32(nreq + 0x1c, 0); /* codec 0 = H.264 */
    put32(nreq + 0x20, feature_id);
    int nrc = g_av.GetNonVclNalUnitStream2(nreq, nout);
    uint64_t sps_len = get64(nout + 0x10);
    uint64_t pps_len = get64(nout + 0x98);
    plog("GetNonVclNalUnitStream2 -> %#x (codec=%u sps_len=%lu pps_len=%lu)\n",
         nrc, get32(nout + 0x08), (unsigned long)sps_len, (unsigned long)pps_len);

    /* QueryVideoEncoderMemorySize (0x90-byte query block, 1280x720 @ 30fps, profile=5) */
    uint8_t q[0x90];
    memset(q, 0, sizeof(q));
    put64(q + 0x00, 0x90);
    put64(q + 0x08, 0x28);
    put32(q + 0x10, 0); /* device type 0 */
    put32(q + 0x14, 5); /* profile 5 = ShareScreen */
    put32(q + 0x18, 3); /* 1280x720 */
    put32(q + 0x1c, 0); /* 30 fps */
    put32(q + 0x24, 0); /* codec 0 = H.264 */
    put32(q + 0x28, feature_id);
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
    plog("QueryVideoEncoderMemorySize -> %#x (size_a=%#lx size_b=%#lx)\n",
         rc, (unsigned long)size_a, (unsigned long)size_b);

    uint8_t enc_mem[0x50];
    memset(enc_mem, 0, sizeof(enc_mem));
    int have_enc_mem = 0;
    if (rc >= 0 && size_a > 0) {
        put64(enc_mem + 0x00, 0x50);
        put32(enc_mem + 0x08, 1); /* mode = 1 (direct memory) */
        rc = g_av.AllocateVideoEncoderMemory(size_a, size_b, enc_mem + 0x10, enc_mem + 0x30);
        plog("AllocateVideoEncoderMemory -> %#x\n", rc);
        plog("  enc_a: sz=%#lx flag=%#lx len=%#lx addr=%#lx\n",
             (unsigned long)get64(enc_mem+0x10), (unsigned long)get64(enc_mem+0x18),
             (unsigned long)get64(enc_mem+0x20), (unsigned long)get64(enc_mem+0x28));
        plog("  enc_b: sz=%#lx flag=%#lx len=%#lx addr=%#lx\n",
             (unsigned long)get64(enc_mem+0x30), (unsigned long)get64(enc_mem+0x38),
             (unsigned long)get64(enc_mem+0x40), (unsigned long)get64(enc_mem+0x48));
        if (rc >= 0) have_enc_mem = 1;
    }

    /* Build OpenVideo block (0x2e0 on 13.20, 0x2e8 on 13.60) */
    uint8_t blk[0x300];
    memset(blk, 0, sizeof(blk));
    put64(blk + 0x000, (uint64_t)(0x2e0 + delta));
    put64(blk + 0x008, 0x28);
    put32(blk + 0x010, 0); /* device type 0 */
    put32(blk + 0x014, 5); /* profile 5 = ShareScreen */
    put32(blk + 0x018, 3); /* 1280x720 */
    put32(blk + 0x01c, 0); /* 30 fps */
    put32(blk + 0x024, 0); /* codec 0 = H.264 */
    put32(blk + 0x028, feature_id);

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

    uint32_t bitrate = 5000000;
    uint32_t per_frame = (uint32_t)(((uint64_t)bitrate * 1001ULL) / (30ULL * 1000ULL));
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

    if (have_enc_mem) memcpy(blk + 0x198 + delta, enc_mem, 0x50);
    put64(blk + 0x1e8 + delta, 8);
    put32(blk + 0x2a0 + delta, vout_mode);
    put32(blk + 0x2a4 + delta, (vout_mode & 1) ? 5 : ((vout_mode & 2) ? 7 : 1));
    blk[0x2b4 + delta] = 1;

    uint64_t vh = 0;
    int vrc = g_av.OpenVideo(&vh, blk, 0);
    plog("sceAvcap2OpenVideo(prof=5, fid=%#x) -> %#x (handle=%#lx)\n", feature_id, vrc, (unsigned long)vh);
    if (vrc >= 0) {
        rc = g_av.Start(vh);
        plog("sceAvcap2Start(video) -> %#x\n", rc);
        if (rc >= 0) {
            FILE *vf = fopen(VIDEO_PATH, "wb");
            const uint8_t sc[4] = {0, 0, 0, 1};
            if (vf && nrc >= 0) {
                if (sps_len > 0 && sps_len <= 0x80) { fwrite(sc, 1, 4, vf); fwrite(nout + 0x18, 1, (size_t)sps_len, vf); }
                if (pps_len > 0 && pps_len <= 0x80) { fwrite(sc, 1, 4, vf); fwrite(nout + 0xa0, 1, (size_t)pps_len, vf); }
            }
            const size_t vcap = 0x17e800;
            uint8_t *vbuf = aligned_alloc(64, vcap);
            if (vbuf) {
                int ok_frames = 0;
                for (int i = 0; i < 60; i++) {
                    uint8_t info[0x70] = {0};
                    if (i == 0) g_av.RequestKeyFrame(vh);
                    int n = g_av.ReadVideo(vh, vbuf, vcap, info, 0 /* blocking */);
                    if (n < 0) {
                        plog("  ReadVideo[%d] err=%#x\n", i, n);
                        if (n != (int)0x8195000e) break;
                        continue;
                    }
                    if (i < 5 || (i % 15) == 0) {
                        plog("  frame[%d]: %d B, key=%u, cnt=%u, ts=%llu, head=%02x %02x %02x %02x %02x\n",
                             i, n, get32(info + 0x14), get32(info + 0x18),
                             (unsigned long long)get64(info + 0x00),
                             vbuf[0], vbuf[1], vbuf[2], vbuf[3], vbuf[4]);
                    }
                    if (vf) fwrite(vbuf, 1, (size_t)n, vf);
                    ok_frames++;
                }
                plog("Video dump complete: %d frames -> %s\n", ok_frames, VIDEO_PATH);
                free(vbuf);
            }
            if (vf) fclose(vf);
            g_av.Stop(vh);
        }
        g_av.Close(vh);
    }

    /* Audio capture: profile 5 (share ring), format 0 (48kHz float32 stereo PCM) */
    uint8_t ap[0x38] = {0};
    put64(ap + 0x00, 0x38);
    put64(ap + 0x08, 0x18);
    put32(ap + 0x10, 0); /* device type 0 */
    put32(ap + 0x14, 5); /* profile 5 = share ring */
    put32(ap + 0x18, 0); /* format 0 = raw float32 stereo PCM */
    uint64_t ah = 0;
    int arc = g_av.OpenAudio(&ah, ap, 0);
    plog("sceAvcap2OpenAudio(prof=5 share, fmt=0 f32) -> %#x (handle=%#lx)\n", arc, (unsigned long)ah);
    if (arc >= 0) {
        arc = g_av.Start(ah);
        plog("sceAvcap2Start(audio) -> %#x\n", arc);
        if (arc >= 0) {
            FILE *af = fopen(AUDIO_PATH, "wb");
            uint8_t *abuf = aligned_alloc(64, 0x2000);
            if (abuf) {
                size_t total_pcm = 0, nz_samples = 0;
                float peak = 0.0f;
                for (int i = 0; i < 60; i++) {
                    uint8_t ainfo[0x10] = {0};
                    int n = g_av.ReadAudio(ah, abuf, 0x2000, ainfo, 0 /* blocking */);
                    if (n < 0) { plog("  ReadAudio[%d] err=%#x\n", i, n); break; }
                    if (i < 3) {
                        plog("  audio[%d]: %d B, info=%016lx %016lx\n",
                             i, n, (unsigned long)get64(ainfo), (unsigned long)get64(ainfo + 8));
                    }
                    const float *f32 = (const float *)abuf;
                    for (int k = 0; k < n / 4; k++) {
                        float v = fabsf(f32[k]);
                        if (v > 1e-6f) nz_samples++;
                        if (v > peak) peak = v;
                    }
                    if (af) fwrite(abuf, 1, (size_t)n, af);
                    total_pcm += (size_t)n;
                }
                plog("Audio dump complete: %zu B (f32 peak=%.4f nz=%zu) -> %s\n",
                     total_pcm, peak, nz_samples, AUDIO_PATH);
                free(abuf);
            }
            if (af) fclose(af);
            g_av.Stop(ah);
        }
        g_av.Close(ah);
    }

    if (have_enc_mem) g_av.FreeEncoderVideoMemory(enc_mem + 0x10, enc_mem + 0x30);
    g_av.Terminate();
    if (ra_started && g_ra_change_state) {
        int crc = g_ra_change_state(feature_id, "STOP", 0, (uint32_t)getpid());
        plog("sceResourceArbitratorChangeState(%u, STOP) -> %#x\n", feature_id, crc);
    }

out:
    plog("avcap2-probe v2 done.\n");
    if (g_log) fclose(g_log);
    return 0;
}
