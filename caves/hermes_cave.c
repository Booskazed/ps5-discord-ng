/* Position-independent Hermes JSI evaluateJavaScript hook cave for SceShellUI.
 *
 * Chains cleanly onto whatever was previously in libhermes-0.11.sprx's JSI vtable
 * slot 2 (including ps5-wh-widgets if installed!). Only intercepts NPXS40003
 * (rnps-control-center) and NPXS40036 (rnps-action-cards) by exact HBC file size
 * and 20-byte header hash (bytes 12..32), applies our ~1.1 KB delta into a
 * dedicated buffer, evaluates our tiny JS prelude, and passes all other bundles
 * (Welcome Hub, Store, etc.) straight through untouched!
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

/* Must match delta layout from ps5-wh-widgets/tools/make_delta.js:
 *   [0]  u64 src_size
 *   [8]  u64 dst_ptr
 *   [16] u64 op_count
 *   [24] u64 built_flag
 *   [32] 20 B src_hash
 *   [56] u64 dst_size
 *   [72] u64 next_delta_ptr
 *   [80] u8  kind (0 = Control Center, 1 = Action Cards)
 *   [96] ops: op_count * { u64 off, u64 word }
 */
struct hermes_ctx {
    uint64_t magic;              /* 0x00: "DSCNGHB1" */
    uint64_t orig_eval;          /* 0x08: previous vtable slot 2 target */
    uint64_t delta_head;         /* 0x10: first delta blob in SceShellUI memory */
    uint64_t cnt_entered;        /* 0x18 */
    uint64_t cnt_swapped_cc;     /* 0x20 */
    uint64_t cnt_swapped_ac;     /* 0x28 */

    /* Synthetic jsi::Buffer objects + vtable + shared_ptr holders (filled by installer) */
    uint64_t buf_vt[4];          /* 0x30: [dtor, dtor, buf_size_fn, buf_data_fn] */
    struct shared_ctrl ctrl;     /* 0x50 */

    struct jsi_buf_obj cc_buf;   /* 0x68 */
    struct shared_holder cc_sh;  /* 0x80 */
    struct jsi_buf_obj ac_buf;   /* 0x90 */
    struct shared_holder ac_sh;  /* 0xa8 */

    struct jsi_buf_obj pre_cc_buf;   /* 0xb8 */
    struct shared_holder pre_cc_sh;  /* 0xd0 */
    struct jsi_buf_obj pre_ac_buf;   /* 0xe0 */
    struct shared_holder pre_ac_sh;  /* 0xf8 */

    uint8_t url_str[24];         /* 0x108: libc++ SSO string "dng" */
};

__attribute__((section(".ctx"), used))
volatile struct hermes_ctx g_ctx;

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

static inline void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)((v >> 8) & 0xff);
    p[2] = (uint8_t)((v >> 16) & 0xff);
    p[3] = (uint8_t)((v >> 24) & 0xff);
}

static void apply_delta(const uint8_t *src, uint8_t *delta) {
    uint8_t *dst = (uint8_t *)(uintptr_t)rd64(delta + 8);
    uint64_t nops = rd64(delta + 16);
    const uint8_t *ops = delta + 96;
    size_t d = 0;

    for (uint64_t k = 0; k < nops; k++) {
        uint64_t off = rd64(ops + k * 16);
        uint64_t w   = rd64(ops + k * 16 + 8);

        if (w & (1ULL << 63)) {
            uint64_t len = w & ~(1ULL << 63);
            const uint8_t *p = delta + off;
            for (uint64_t i = 0; i < len; i++) dst[d++] = p[i];
        } else if (w & (1ULL << 62)) {
            uint32_t a = (uint32_t)(w & 0x1ffffffULL);
            uint32_t b = (uint32_t)((w >> 25) & 0x1ffffffULL);
            uint32_t count = (uint32_t)((w >> 50) & 0xfffULL);
            const uint8_t *p = src + off;
            for (uint32_t r = 0; r < count; r++) {
                uint32_t w0 = rd32(p);
                uint32_t w1 = rd32(p + 4);
                uint32_t w2 = rd32(p + 8);
                uint32_t w3 = rd32(p + 12);
                wr32(dst + d,      (w0 & 0xfe000000u) | ((w0 + a) & 0x1ffffffu));
                wr32(dst + d + 4,  w1);
                wr32(dst + d + 8,  (w2 & 0xfe000000u) | ((w2 + b) & 0x1ffffffu));
                wr32(dst + d + 12, w3);
                p += 16;
                d += 16;
            }
        } else {
            const uint8_t *p = src + off;
            for (uint64_t i = 0; i < w; i++) dst[d++] = p[i];
        }
    }

    /* Mark built = 1 */
    *(uint64_t *)(delta + 24) = 1;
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
            if (sz >= 0x100000) {
                const uint8_t *data = ((fn_buf_data_t)vt[3])(buf);
                if (data && rd64(data) == 0x1F1903C103BC1FC6ULL) {
                    uint8_t *delta = (uint8_t *)(uintptr_t)g_ctx.delta_head;
                    while (delta) {
                        uint64_t src_sz = rd64(delta + 0);
                        if (src_sz == (uint64_t)sz) {
                            int eq = 1;
                            for (int i = 0; i < 20; i++) {
                                if (data[12 + i] != delta[32 + i]) { eq = 0; break; }
                            }
                            if (eq) {
                                if (rd64(delta + 24) == 0) {
                                    apply_delta(data, delta);
                                }
                                uint8_t kind = delta[80];
                                uint64_t dst_ptr = rd64(delta + 8);
                                uint64_t dst_sz  = rd64(delta + 56);
                                uint8_t tmp_sret[32];
                                if (kind == 0) {
                                    g_ctx.cc_buf.data = dst_ptr;
                                    g_ctx.cc_buf.size = dst_sz;
                                    orig(tmp_sret, rt, (const void *)&g_ctx.pre_cc_sh, (const void *)g_ctx.url_str);
                                    g_ctx.cnt_swapped_cc++;
                                    return orig(sret, rt, (const void *)&g_ctx.cc_sh, url);
                                } else {
                                    g_ctx.ac_buf.data = dst_ptr;
                                    g_ctx.ac_buf.size = dst_sz;
                                    orig(tmp_sret, rt, (const void *)&g_ctx.pre_ac_sh, (const void *)g_ctx.url_str);
                                    g_ctx.cnt_swapped_ac++;
                                    return orig(sret, rt, (const void *)&g_ctx.ac_sh, url);
                                }
                            }
                        }
                        delta = (uint8_t *)(uintptr_t)rd64(delta + 72);
                    }
                }
            }
        }
    }

    return orig(sret, rt, buf_holder, url);
}
