/* P0a offline-built probe for libSceAvcap2 (FW 13.20 & 13.60).
 *
 * Tests:
 *   - Whether SceAvCapture (NPXS40100) accepts a standalone elfldr payload,
 *           and if not, whether spoofing ScePartyDaemon's authid/caps unlocks it.
 *   - Dumps SPS/PPS + 120 frames (~4s) of HW-encoded H.264 to
 *           /data/discord_ng/probe_video.h264, logging frame sizes, IDR flags,
 *           timestamps, and any 0x8195xxxx errors.
 *   - Dumps ~4s of Avcap2 audio PCM to /data/discord_ng/probe_audio.pcm
 *           so we can verify 48kHz S16 stereo and check for Discord voice echo.
 */
#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/user.h>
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

static pid_t find_pid(const char *name) {
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0 };
    size_t sz = 0;
    if (sysctl(mib, 4, NULL, &sz, NULL, 0) < 0 || !sz) return -1;
    uint8_t *buf = malloc(sz);
    if (!buf) return -1;
    pid_t found = -1;
    if (sysctl(mib, 4, buf, &sz, NULL, 0) == 0) {
        size_t off = 0;
        while (off < sz) {
            struct kinfo_proc *ki = (struct kinfo_proc *)(buf + off);
            if (ki->ki_structsize <= 0) break;
            if (strcmp(ki->ki_comm, name) == 0) { found = ki->ki_pid; break; }
            off += (size_t)ki->ki_structsize;
        }
    }
    free(buf);
    return found;
}

/* libSceAvcap2.sprx function pointers */
typedef int (*fn_init_t)(void);
typedef int (*fn_term_t)(void);
typedef int (*fn_get_support_t)(void *info32);
typedef int (*fn_get_vout_mode_t)(uint32_t *mode);
typedef int (*fn_query_mem_t)(const void *q90, uint64_t *size, uint64_t *align);
typedef int (*fn_alloc_mem_t)(uint64_t size, uint64_t align, void *out_a, void *out_b);
typedef int (*fn_free_mem_t)(void *a, void *b);
typedef int (*fn_open_video_t)(uint64_t *handle, const void *block, uint32_t flags);
typedef int (*fn_open_audio_t)(uint64_t *handle, const void *params, uint32_t flags);
typedef int (*fn_start_t)(uint64_t handle);
typedef int (*fn_stop_t)(uint64_t handle);
typedef int (*fn_close_t)(uint64_t handle);
typedef int (*fn_get_non_vcl2_t)(const void *req28, void *out1a8);
typedef int (*fn_read_video_t)(uint64_t handle, void *buf, uint64_t cap, void *info70, int blocking);
typedef int (*fn_read_audio_t)(uint64_t handle, void *buf, uint64_t cap, void *info10, int blocking);
typedef int (*fn_req_keyframe_t)(uint64_t handle);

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

typedef int (*fn_ra_get_list_t)(uint32_t ids[32]);
static fn_ra_get_list_t g_ra_get_list = NULL;

static int resolve_avcap2(void) {
    int res = 0;
    /* Preload dependencies (libSceLibcInternal + libSceIpmi + libSceAvSetting) */
    int h_libc = sceKernelLoadStartModule("/system/common/lib/libSceLibcInternal.sprx", 0, NULL, 0, NULL, &res);
    plog("LoadStart libSceLibcInternal.sprx -> h=%#x res=%#x\n", h_libc, res);
    int h_ipmi = sceKernelLoadStartModule("/system/common/lib/libSceIpmi.sprx", 0, NULL, 0, NULL, &res);
    plog("LoadStart libSceIpmi.sprx -> h=%#x res=%#x\n", h_ipmi, res);
    int h_avs = sceKernelLoadStartModule("/system/common/lib/libSceAvSetting.sprx", 0, NULL, 0, NULL, &res);
    plog("LoadStart libSceAvSetting.sprx -> h=%#x res=%#x\n", h_avs, res);
    int h_ra = sceKernelLoadStartModule("/system/common/lib/libSceResourceArbitrator.sprx", 0, NULL, 0, NULL, &res);
    plog("LoadStart libSceResourceArbitrator.sprx -> h=%#x res=%#x\n", h_ra, res);
    if (h_ra >= 0) {
        g_ra_get_list = (fn_ra_get_list_t)kernel_dynlib_resolve(getpid(), (uint32_t)h_ra, "fBX+DBOwNis");
        plog("Resolve sceResourceArbitratorGetFeatureIdList -> %p\n", (void *)g_ra_get_list);
    }

    int h = sceKernelLoadStartModule("/system/common/lib/libSceAvcap2.sprx", 0, NULL, 0, NULL, &res);
    plog("LoadStart libSceAvcap2.sprx -> h=%#x res=%#x\n", h, res);
    if (h < 0) return -1;

    pid_t me = getpid();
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

static int run_probe_attempt(const char *label, int is_1360) {
    plog("\n=== Probe attempt: %s (is_1360=%d) ===\n", label, is_1360);
    int rc = g_av.Initialize();
    plog("sceAvcap2Initialize -> %#x\n", rc);
    if (rc < 0) return rc;

    uint8_t sup[32] = {0};
    rc = g_av.GetSupportInformation(sup);
    plog("sceAvcap2GetSupportInformation -> %#x (sup[0x18]=%u)\n", rc, sup[0x18]);

    uint32_t vout_mode = 0;
    rc = g_av.GetVideoOutMode(&vout_mode);
    plog("sceAvcap2GetVideoOutMode -> %#x (mode=%#x)\n", rc, vout_mode);

    /* Query currently active ResourceArbitrator feature IDs (required in blk+0x28!) */
    uint32_t feature_id = 0;
    uint32_t ra_ids[32];
    memset(ra_ids, 0, sizeof(ra_ids));
    if (g_ra_get_list) {
        int rrc = g_ra_get_list(ra_ids);
        plog("sceResourceArbitratorGetFeatureIdList -> %#x\n", rrc);
        if (rrc >= 0) {
            plog("  active feature_ids:");
            for (int i = 0; i < 32; i++) {
                if (ra_ids[i] != 0) {
                    plog(" [%d]=%#x", i, ra_ids[i]);
                    if (!feature_id) feature_id = ra_ids[i];
                }
            }
            plog("\n  using feature_id=%#x\n", feature_id);
        }
    }

    /* QueryVideoEncoderMemorySize (0x90-byte query block, 1280x720 @ 30fps, profile=5 Share Screen) */
    uint8_t q[0x90];
    memset(q, 0, sizeof(q));
    put64(q + 0x00, 0x90);
    put64(q + 0x08, 0x28);
    put64(q + 0x10, 0x500000000ULL); /* profile 5 = ScePartyDaemon Share Screen */
    put32(q + 0x18, 3); /* 1280x720 */
    put32(q + 0x1c, 0); /* 30 fps */
    put32(q + 0x28, feature_id);
    put64(q + 0x30, 0x58);
    put64(q + 0x38, 0x18);
    put64(q + 0x50, 0x10);
    q[0x58] = 1;
    put32(q + 0x5c, 9);
    put64(q + 0x60, 0x18);
    q[0x68] = 1;
    put32(q + 0x6c, 0xdc);

    uint64_t enc_sz = 0, enc_align = 0;
    rc = g_av.QueryVideoEncoderMemorySize(q, &enc_sz, &enc_align);
    plog("QueryVideoEncoderMemorySize -> %#x (size=%#lx align=%#lx)\n",
         rc, (unsigned long)enc_sz, (unsigned long)enc_align);

    uint8_t enc_mem[0x50];
    memset(enc_mem, 0, sizeof(enc_mem));
    int have_enc_mem = 0;
    if (rc >= 0 && enc_sz > 0) {
        put64(enc_mem + 0x00, 0x50);
        put32(enc_mem + 0x08, 1); /* mode = 1 (direct memory) */
        rc = g_av.AllocateVideoEncoderMemory(enc_sz, enc_align, enc_mem + 0x10, enc_mem + 0x30);
        plog("AllocateVideoEncoderMemory -> %#x\n", rc);
        plog("  enc_a: sz=%#lx unk=%#lx addr=%#lx len=%#lx\n",
             (unsigned long)get64(enc_mem+0x10), (unsigned long)get64(enc_mem+0x18),
             (unsigned long)get64(enc_mem+0x20), (unsigned long)get64(enc_mem+0x28));
        plog("  enc_b: sz=%#lx unk=%#lx addr=%#lx len=%#lx\n",
             (unsigned long)get64(enc_mem+0x30), (unsigned long)get64(enc_mem+0x38),
             (unsigned long)get64(enc_mem+0x40), (unsigned long)get64(enc_mem+0x48));
        if (rc >= 0) have_enc_mem = 1;
    }

    /* Build OpenVideo block (0x2e0 on 13.20, 0x2e8 on 13.60) */
    const int delta = is_1360 ? 8 : 0;
    uint8_t blk[0x300];
    memset(blk, 0, sizeof(blk));
    put64(blk + 0x000, (uint64_t)(0x2e0 + delta));
    put64(blk + 0x008, 0x28);
    put64(blk + 0x010, 0x500000000ULL); /* profile 5 = Share Screen */
    put32(blk + 0x018, 3); /* 1280x720 */
    put32(blk + 0x01c, 0); /* 30 fps */
    put32(blk + 0x028, feature_id); /* active ResourceArbitrator feature_id! */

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

    /* Encode config sub-block (+0xb8) */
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

    /* Encoder memory block (0x50 B at +0x198 on 13.20, +0x1a0 on 13.60) */
    if (have_enc_mem) {
        memcpy(blk + 0x198 + delta, enc_mem, 0x50);
    }
    put64(blk + 0x1e8 + delta, 8);
    put32(blk + 0x2a0 + delta, vout_mode);
    put32(blk + 0x2a4 + delta, (vout_mode & 1) ? 5 : ((vout_mode & 2) ? 7 : 1));
    blk[0x2b4 + delta] = 1;

    uint64_t vh = 0;
    uint32_t winning_prof = 5;
    int vrc = g_av.OpenVideo(&vh, blk, 0);
    plog("sceAvcap2OpenVideo(prof=5) -> %#x (handle=%#lx)\n", vrc, (unsigned long)vh);
    if (vrc < 0) {
        const uint32_t profs[] = {6, 7, 8, 9, 10, 2, 0, 1, 3, 4};
        for (size_t pi = 0; pi < sizeof(profs)/sizeof(profs[0]) && vrc < 0; pi++) {
            put32(blk + 0x014, profs[pi]);
            vrc = g_av.OpenVideo(&vh, blk, 0);
            plog("sceAvcap2OpenVideo(prof=%u) -> %#x (handle=%#lx)\n", profs[pi], vrc, (unsigned long)vh);
            if (vrc >= 0) winning_prof = profs[pi];
        }
    }
    if (vrc >= 0) {
        rc = g_av.Start(vh);
        plog("sceAvcap2Start(video) -> %#x\n", rc);

        if (rc >= 0) {
            FILE *vf = fopen(VIDEO_PATH, "wb");
            /* Fetch SPS/PPS */
            uint8_t nreq[0x28] = {0}, nout[0x1a8] = {0};
            put64(nreq + 0x00, 0x28);
            put64(nreq + 0x08, ((uint64_t)winning_prof) << 32);
            put32(nreq + 0x10, 3); /* 720p */
            put32(nreq + 0x14, 0); /* 30fps */
            put32(nreq + 0x20, feature_id);
            int nrc = g_av.GetNonVclNalUnitStream2(nreq, nout);
            plog("GetNonVclNalUnitStream2 -> %#x\n", nrc);
            if (nrc >= 0 && vf) {
                plog("  nout[0..31]: %08x %08x %08x %08x %08x %08x %08x %08x\n",
                     get32(nout), get32(nout+4), get32(nout+8), get32(nout+12),
                     get32(nout+16), get32(nout+20), get32(nout+24), get32(nout+28));
                fwrite(nout, 1, sizeof(nout), vf);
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

    /* Audio capture test (0x38-byte params block: format=0 PCM, feature_id at +0x1c) */
    uint8_t ap[0x38] = {0};
    put64(ap + 0x00, 0x38);
    put64(ap + 0x08, 0x18);
    put32(ap + 0x10, 0); /* 0 = 48kHz stereo S16 PCM */
    put32(ap + 0x1c, feature_id);
    uint64_t ah = 0;
    int arc = g_av.OpenAudio(&ah, ap, 0);
    plog("sceAvcap2OpenAudio(fmt=0, fid=%#x) -> %#x (handle=%#lx)\n", feature_id, arc, (unsigned long)ah);
    if (arc >= 0) {
        arc = g_av.Start(ah);
        plog("sceAvcap2Start(audio) -> %#x\n", arc);
        if (arc >= 0) {
            FILE *af = fopen(AUDIO_PATH, "wb");
            uint8_t *abuf = aligned_alloc(64, 0x2000);
            if (abuf) {
                size_t total_pcm = 0, nz_samples = 0;
                int peak = 0;
                for (int i = 0; i < 60; i++) {
                    uint8_t ainfo[0x10] = {0};
                    int n = g_av.ReadAudio(ah, abuf, 0x2000, ainfo, 0 /* blocking */);
                    if (n < 0) { plog("  ReadAudio[%d] err=%#x\n", i, n); break; }
                    if (i < 3) {
                        plog("  audio[%d]: %d B, info=%016lx %016lx\n",
                             i, n, (unsigned long)get64(ainfo), (unsigned long)get64(ainfo + 8));
                    }
                    const int16_t *s16 = (const int16_t *)abuf;
                    for (int k = 0; k < n / 2; k++) {
                        int v = s16[k] < 0 ? -s16[k] : s16[k];
                        if (v > 0) nz_samples++;
                        if (v > peak) peak = v;
                    }
                    if (af) fwrite(abuf, 1, (size_t)n, af);
                    total_pcm += (size_t)n;
                }
                plog("Audio dump complete: %zu B (peak=%d nz=%zu) -> %s\n",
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
    return (vrc < 0) ? vrc : 0;
}

int main(void) {
    mkdir("/data/discord_ng", 0700);
    g_log = fopen(LOG_PATH, "wb");

    uint32_t fw_raw = kernel_get_fw_version();
    uint32_t fw_hi = (fw_raw >> 16) & 0xffff;
    int is_1360 = (fw_hi >= 0x1360);
    plog("avcap2-probe starting (fw=%#x, is_1360=%d, pid=%d)\n", fw_raw, is_1360, (int)getpid());

    if (resolve_avcap2() != 0) goto out;

    /* Pass 1: native elfldr payload privileges */
    int rc = run_probe_attempt("native_payload_authid", is_1360);
    if (rc < 0) {
        /* Pass 2: temporarily spoof ScePartyDaemon authid + caps */
        pid_t pd_pid = find_pid("ScePartyDaemon");
        if (pd_pid > 0) {
            pid_t me = getpid();
            uint64_t orig_auth = kernel_get_ucred_authid(me);
            uint8_t orig_caps[16] = {0}, pd_caps[16] = {0};
            kernel_get_ucred_caps(me, orig_caps);
            uint64_t pd_auth = kernel_get_ucred_authid(pd_pid);
            kernel_get_ucred_caps(pd_pid, pd_caps);
            plog("Spoofing ScePartyDaemon (pid=%d) authid %#lx -> %#lx\n",
                 (int)pd_pid, (unsigned long)orig_auth, (unsigned long)pd_auth);
            kernel_set_ucred_authid(me, pd_auth);
            kernel_set_ucred_caps(me, pd_caps);

            run_probe_attempt("spoofed_partydaemon_authid", is_1360);

            kernel_set_ucred_authid(me, orig_auth);
            kernel_set_ucred_caps(me, orig_caps);
        } else {
            plog("ScePartyDaemon not found for authid spoof retry\n");
        }
    }

out:
    plog("avcap2-probe done.\n");
    if (g_log) fclose(g_log);
    return 0;
}
