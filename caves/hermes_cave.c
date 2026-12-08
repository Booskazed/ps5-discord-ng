/* Position-independent Hermes JSI evaluateJavaScript hook cave for SceShellUI.
 *
 * Chains cleanly onto whatever was previously in libhermes-0.11.sprx's JSI vtable
 * slot 2 (including ps5-wh-widgets if installed!).
 *
 * Firmware- and CDN-revision-independent: whenever a large HBC v89 bundle
 * (>= 2 MB) is evaluated for the first time, signals ps5-discord-ng's resident
 * watcher via shared memory in g_ctx. ps5-discord-ng dynamically checks if it is
 * NPXS40036 (rnps-action-cards), patches it on the fly into ac_dst, and caches
 * its 20-byte sourceHash (or negative-caches non-AC bundles like Welcome Hub).
 */
#include <stdint.h>
#include <stddef.h>

typedef void *(*fn_eval_js_t)(void *sret, void *rt, const void *buf_holder, const void *url);
typedef size_t (*fn_buf_size_t)(const void *buf);
typedef const uint8_t *(*fn_buf_data_t)(const void *buf);

struct jsi_buf_obj {
    const void *vtable;
    uint64_t size;
    uint64_t data;
};

struct shared_ctrl {
    uint64_t vtable;
    uint64_t strong;
    uint64_t weak;
};

struct shared_holder {
    uint64_t ptr;
    uint64_t ctrl;
};

#define SKIP_MAX 16

/* Exact offsets must match src/hermes_ui.c */
struct hermes_ctx {
    uint64_t magic;              /* 0x000: "DSCNGHB2" */
    uint64_t orig_eval;          /* 0x008: previous vtable slot 2 target */
    uint64_t ac_dst_ptr;         /* 0x010: pre-allocated 12 MB RW buffer for rebuilt AC HBC */
    uint64_t cnt_entered;        /* 0x018 */
    uint64_t cnt_swapped_ac;     /* 0x020 */
    uint64_t cnt_requests;       /* 0x028 */

    /* Synthetic jsi::Buffer objects + vtable + shared_ptr holders */
    uint64_t buf_vt[4];          /* 0x030: [dtor, dtor, buf_size_fn, buf_data_fn] */
    struct shared_ctrl ctrl;     /* 0x050 */

    struct jsi_buf_obj ac_buf;   /* 0x068 */
    struct shared_holder ac_sh;  /* 0x080 */

    struct jsi_buf_obj pre_ac_buf;   /* 0x090 */
    struct shared_holder pre_ac_sh;  /* 0x0a8 */

    uint8_t url_str[24];         /* 0x0b8: libc++ SSO string "dng" */

    /* Dynamic patch handshake + positive/negative sourceHash cache */
    uint64_t req_status;         /* 0x0d0: 0=idle, 1=pending, 2=ac_ready, 3=skip, 4=ac_pre_only, 5=ov_ready */
    uint64_t req_src_ptr;        /* 0x0d8 */
    uint64_t req_src_sz;         /* 0x0e0 */
    uint64_t dyn_built;          /* 0x0e8: 1 if ac_dst holds patched NPXS40036 */
    uint64_t dyn_dst_sz;         /* 0x0f0 */
    uint8_t  dyn_hash[24];       /* 0x0f8: 20-byte sourceHash (+4 pad) */
    uint32_t skip_count;         /* 0x110: number of cached non-target hashes (<= SKIP_MAX) */
    uint32_t pad0;               /* 0x114: AC patcher version */
    uint8_t  skip_hashes[SKIP_MAX][20]; /* 0x118: 320 B -> ends at 0x258 */

    /* NPXS40297 (rnps-social-interaction-overlay) cache + buffers */
    uint64_t ov_dst_ptr;         /* 0x258: pre-allocated 4 MB RW buffer for rebuilt overlay HBC */
    uint64_t ov_built;           /* 0x260: 1 if ov_dst holds patched NPXS40297 */
    uint64_t ov_dst_sz;          /* 0x268 */
    uint8_t  ov_hash[24];        /* 0x270: 20-byte sourceHash (+4 pad) */
    uint32_t ov_patch_ver;       /* 0x288 */
    uint32_t ov_pad;             /* 0x28c */
    struct jsi_buf_obj ov_buf;   /* 0x290 */
    struct shared_holder ov_sh;  /* 0x2a8 */
    struct jsi_buf_obj pre_ov_buf;  /* 0x2b8 */
    struct shared_holder pre_ov_sh; /* 0x2d0 */
    uint64_t cnt_swapped_ov;     /* 0x2e0 */
};

/* static: forces RIP-relative access. As a global (even hidden) the compiler went
 * through the GOT, and ld.lld (non-PIE link) relaxed `add reg, [g_ctx@GOT]` into an
 * absolute `add reg, 0` — so hash_eq() read address 0xf8 / 0x118 and SIGSEGV'd
 * SceShellUI as soon as a cached hash existed. */
__attribute__((section(".ctx"), used))
static volatile struct hermes_ctx g_ctx;

__attribute__((visibility("default")))
void dng_buf_dtor(void *self) { (void)self; }

__attribute__((visibility("default")))
size_t dng_buf_size(const void *self) {
    return (size_t)((const struct jsi_buf_obj *)self)->size;
}

__attribute__((visibility("default")))
const uint8_t *dng_buf_data(const void *self) {
    return (const uint8_t *)(uintptr_t)((const struct jsi_buf_obj *)self)->data;
}

static inline uint64_t rd64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}

static inline uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline int hash_eq(const uint8_t *a, const volatile uint8_t *b) {
    for (int i = 0; i < 20; i++) {
        if (a[i] != b[i]) return 0;
    }
    return 1;
}

__attribute__((visibility("default")))
void *hook_eval_js(void *sret, void *rt, const void *buf_holder, const void *url) {
    g_ctx.cnt_entered++;
    fn_eval_js_t orig = (fn_eval_js_t)g_ctx.orig_eval;

    if (buf_holder) {
        const void *buf = *(const void *const *)buf_holder;
        if (buf) {
            const void *const *vt = *(const void *const *const *)buf;
            size_t sz = ((fn_buf_size_t)vt[2])(buf);
            if (sz >= 0x200000) {
                const uint8_t *data = ((fn_buf_data_t)vt[3])(buf);
                if (data && rd64(data) == 0x1F1903C103BC1FC6ULL && rd32(data + 8) == 89u) {
                    const uint8_t *shash = data + 12;

                    /* 1. Positive cache hit: already patched this NPXS40036 revision */
                    if (g_ctx.dyn_built == 1 && hash_eq(shash, g_ctx.dyn_hash)) {
                        uint8_t tmp_sret[32];
                        g_ctx.ac_buf.data = g_ctx.ac_dst_ptr;
                        g_ctx.ac_buf.size = g_ctx.dyn_dst_sz;
                        orig(tmp_sret, rt, (const void *)&g_ctx.pre_ac_sh, (const void *)g_ctx.url_str);
                        g_ctx.cnt_swapped_ac++;
                        return orig(sret, rt, (const void *)&g_ctx.ac_sh, url);
                    }

                    /* 1b. Positive cache hit: already patched this NPXS40297 overlay revision */
                    if (g_ctx.ov_built == 1 && hash_eq(shash, g_ctx.ov_hash)) {
                        uint8_t tmp_sret[32];
                        g_ctx.ov_buf.data = g_ctx.ov_dst_ptr;
                        g_ctx.ov_buf.size = g_ctx.ov_dst_sz;
                        orig(tmp_sret, rt, (const void *)&g_ctx.pre_ov_sh, (const void *)g_ctx.url_str);
                        g_ctx.cnt_swapped_ov++;
                        return orig(sret, rt, (const void *)&g_ctx.ov_sh, url);
                    }

                    /* 2. Negative cache hit: known non-AC bundle (Welcome Hub, Control Center, etc.) */
                    uint32_t nskip = g_ctx.skip_count;
                    if (nskip > SKIP_MAX) nskip = SKIP_MAX;
                    for (uint32_t i = 0; i < nskip; i++) {
                        if (hash_eq(shash, g_ctx.skip_hashes[i])) {
                            return orig(sret, rt, buf_holder, url);
                        }
                    }

                    /* 3. Cache miss: ask resident ps5-discord-ng watcher to inspect & patch */
                    if (g_ctx.req_status == 0) {
                        g_ctx.req_src_ptr = (uint64_t)(uintptr_t)data;
                        g_ctx.req_src_sz  = (uint64_t)sz;
                        __sync_synchronize();
                        g_ctx.req_status  = 1;
                        g_ctx.cnt_requests++;

                        /* Wait up to ~2s for ps5-discord-ng to inspect/patch (typically ~30-60 ms) */
                        uint64_t st = 1;
                        for (uint32_t spin = 0; spin < 250000000u; spin++) {
                            __builtin_ia32_pause();
                            st = g_ctx.req_status;
                            if (st != 1) break;
                        }
                        g_ctx.req_status = 0;

                        if (st == 2 && g_ctx.dyn_built == 1) {
                            uint8_t tmp_sret[32];
                            g_ctx.ac_buf.data = g_ctx.ac_dst_ptr;
                            g_ctx.ac_buf.size = g_ctx.dyn_dst_sz;
                            orig(tmp_sret, rt, (const void *)&g_ctx.pre_ac_sh, (const void *)g_ctx.url_str);
                            g_ctx.cnt_swapped_ac++;
                            return orig(sret, rt, (const void *)&g_ctx.ac_sh, url);
                        }
                        if (st == 5 && g_ctx.ov_built == 1) {
                            uint8_t tmp_sret[32];
                            g_ctx.ov_buf.data = g_ctx.ov_dst_ptr;
                            g_ctx.ov_buf.size = g_ctx.ov_dst_sz;
                            orig(tmp_sret, rt, (const void *)&g_ctx.pre_ov_sh, (const void *)g_ctx.url_str);
                            g_ctx.cnt_swapped_ov++;
                            return orig(sret, rt, (const void *)&g_ctx.ov_sh, url);
                        }
                        if (st == 4) {
                            /* Prelude-only fallback: NPXS40036 patch failed/oversized,
                             * still inject PRELUDE_AC so web-panel VC join/leave works. */
                            uint8_t tmp_sret[32];
                            orig(tmp_sret, rt, (const void *)&g_ctx.pre_ac_sh, (const void *)g_ctx.url_str);
                            g_ctx.cnt_swapped_ac++;
                            return orig(sret, rt, buf_holder, url);
                        }
                    }
                }
            }
        }
    }

    return orig(sret, rt, buf_holder, url);
}
