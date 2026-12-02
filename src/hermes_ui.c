#include "hermes_ui.h"
#include "caves_embed.h"
#include "hbc_deltas_embed.h"
#include "stream_log.h"

#include <ps5/kernel.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

/* Signature bytes for libhermes-0.11.sprx runtime discovery (firmware-independent) */
static const uint8_t SIG_EVAL_P[28] = {
    0x55,0x48,0x89,0xe5,0x41,0x56,0x53,0x48,0x83,0xec,0x20,0x4c,0x8b,0x35,
    0x00,0x00,0x00,0x00,0x48,0x89,0xfb,0x49,0x89,0xc8,0xc5,0xf8,0x57,0xc0
};
static const uint8_t SIG_EVAL_M[28] = {
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,0,0,0,0,1,1,1,1,1,1,1,1,1,1
};
static const uint8_t SIG_PREP_P[31] = {
    0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x41,0x55,0x41,0x54,0x53,0x48,0x83,0xec,0x48,
    0x4c,0x8b,0x25,0x00,0x00,0x00,0x00,0xc5,0xf8,0x57,0xc0,0x49,0x89,0xce
};
static const uint8_t SIG_PREP_M[31] = {
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,0,0,0,0,1,1,1,1,1,1,1
};
static const uint8_t SIG_EPREP_P[30] = {
    0x55,0x48,0x89,0xe5,0x41,0x57,0x41,0x56,0x41,0x55,0x41,0x54,0x53,
    0x48,0x81,0xec,0xa8,0x01,0x00,0x00,0x48,0x8b,0x05,0x00,0x00,0x00,0x00,0x49,0x89,0xf6
};
static const uint8_t SIG_EPREP_M[30] = {
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,0,0,0,0,1,1,1
};

/* Tiny JS prelude injected into NPXS40003 (rnps-control-center) */
static const char PRELUDE_CC[] =
"(function(){"
"if(globalThis.__dngCC)return;globalThis.__dngCC=1;"
"globalThis.__dngState={state:'idle',paused:false,preset:3};"
"var P=['720p30','720p60','1080p30','1080p60'];"
"function poll(){"
"  try{fetch('http://127.0.0.1:8099/api/status').then(function(r){return r.json();})"
"    .then(function(s){if(s&&s.state)globalThis.__dngState=s;}).catch(function(){});}catch(e){}"
"}"
"try{setInterval(poll,2500);poll();}catch(e){}"
"globalThis.__dngPatchCard=function(card,ctype){"
"  try{"
"    if(ctype!=='DISCORD'||!card||!Array.isArray(card.cardMenu))return;"
"    var st=globalThis.__dngState||{state:'idle',paused:false,preset:3};"
"    var live=(st.state==='live'||st.state==='connecting');"
"    var q=P[st.preset]||P[3];"
"    var lbl=live?(st.paused?'Stop Go Live (Paused)':'Stop Go Live'):'Go Live';"
"    card.cardMenu.unshift("
"      {value:{action:'ac-real-time-communication-discord-go-live',params:{}},label:lbl,description:'Discord '+q,disabled:false},"
"      {value:{action:'ac-real-time-communication-discord-quality',params:{}},label:'Stream Quality',description:q,disabled:live}"
"    );"
"    if(live&&card.message){card.message.metaDataDescription1=st.paused?'Go Live Paused':('LIVE \u00b7 '+q);}"
"  }catch(e){}"
"};"
"})();";

/* Tiny JS prelude injected into NPXS40036 (rnps-action-cards) */
static const char PRELUDE_AC[] =
"(function(){"
"if(globalThis.__dngAC)return;globalThis.__dngAC=1;"
"globalThis.__dngHandleAction=function(action,params){"
"  try{"
"    if(action==='ac-real-time-communication-discord-go-live'){"
"      fetch('http://127.0.0.1:8099/api/toggle',{method:'POST'}).catch(function(){});"
"      return true;"
"    }"
"    if(action==='ac-real-time-communication-discord-quality'){"
"      fetch('http://127.0.0.1:8099/api/preset',{method:'POST'}).catch(function(){});"
"      return true;"
"    }"
"  }catch(e){}"
"  return false;"
"};"
"})();";

static inline void put64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }

static intptr_t find_unique(const uint8_t *buf, size_t n, const uint8_t *pat, const uint8_t *msk, size_t plen) {
    intptr_t found = -1;
    if (plen == 0 || n < plen) return -1;
    for (size_t i = 0; i + plen <= n; i++) {
        size_t k = 0;
        for (; k < plen; k++) if (msk[k] && buf[i + k] != pat[k]) break;
        if (k == plen) {
            if (found >= 0) return -2;
            found = (intptr_t)i;
        }
    }
    return found;
}

static intptr_t find_pair(const uint8_t *buf, size_t n, uint64_t a, uint64_t b) {
    uint8_t pair[16];
    memcpy(pair, &a, 8);
    memcpy(pair + 8, &b, 8);
    intptr_t found = -1;
    if (n < 16) return -1;
    for (size_t i = 0; i + 16 <= n; i++) {
        if (memcmp(buf + i, pair, 16) == 0) {
            if (found >= 0) return -2;
            found = (intptr_t)i;
        }
    }
    return found;
}

static int discover_vslot(pid_t pid, uintptr_t base, fn_remote_read_t r_read, uintptr_t *slot_out) {
    uintptr_t p = base, text_end = 0;
    while (p - base < 0x800000u) {
        int pr = kernel_get_vmem_protection(pid, p, 1);
        if (pr < 0) break;
        if (!text_end && !(pr & PROT_EXEC)) text_end = p;
        p += 0x1000u;
    }
    size_t imglen = p - base;
    size_t textlen = (text_end ? text_end : p) - base;
    if (imglen < 0x10000u || textlen < 0x1000u) return -1;

    uint8_t *mod = malloc(imglen);
    if (!mod) return -1;
    for (size_t o = 0; o < imglen; ) {
        size_t chunk = imglen - o;
        if (chunk > 0x40000u) chunk = 0x40000u;
        if (r_read(pid, base + o, mod + o, chunk) != 0) { free(mod); return -1; }
        o += chunk;
    }

    intptr_t ev = find_unique(mod, textlen, SIG_EVAL_P, SIG_EVAL_M, sizeof(SIG_EVAL_P));
    intptr_t pr = find_unique(mod, textlen, SIG_PREP_P, SIG_PREP_M, sizeof(SIG_PREP_P));
    intptr_t ep = find_unique(mod, textlen, SIG_EPREP_P, SIG_EPREP_M, sizeof(SIG_EPREP_P));
    if (ev < 0 || pr < 0 || ep < 0) { free(mod); return -1; }

    intptr_t pair_off = find_pair(mod + textlen, imglen - textlen,
                                  (uint64_t)(base + (uintptr_t)pr),
                                  (uint64_t)(base + (uintptr_t)ep));
    free(mod);
    if (pair_off < 8) return -1;
    *slot_out = base + textlen + (uintptr_t)pair_off - 8;
    return 0;
}

int hermes_ui_install(pid_t shell_pid, uintptr_t gadget,
                      fn_remote_mmap_rwx_t r_mmap,
                      fn_remote_read_t r_read,
                      fn_remote_write_t r_write) {
    uint32_t h_hermes = 0;
    if (kernel_dynlib_handle(shell_pid, "libhermes-0.11.sprx", &h_hermes) != 0) {
        slog("[hermes_ui] libhermes-0.11.sprx not loaded in SceShellUI\n");
        return -1;
    }
    uintptr_t h_base = kernel_dynlib_mapbase_addr(shell_pid, h_hermes);
    if (!h_base) return -1;

    uintptr_t vslot = 0;
    if (discover_vslot(shell_pid, h_base, r_read, &vslot) != 0) {
        slog("[hermes_ui] failed to discover evaluateJavaScript vtable slot\n");
        return -1;
    }

    uint64_t cur_slot = 0;
    if (r_read(shell_pid, vslot, &cur_slot, 8) != 0 || !cur_slot) return -1;

    /* Guard against hooking ourselves twice if ps5-discord-ng.elf is re-run */
    uint8_t probe[8] = {0};
    if (cur_slot >= HB_SYM_HOOK_EVAL_JS &&
        r_read(shell_pid, (uintptr_t)(cur_slot - HB_SYM_HOOK_EVAL_JS), probe, 8) == 0 &&
        memcmp(probe, "DSCNGHB1", 8) == 0) {
        slog("[hermes_ui] already installed at vslot=%#lx -> %#lx\n",
             (unsigned long)vslot, (unsigned long)cur_slot);
        return 0;
    }

    /* Allocate destination buffers for rebuilt NPXS40003 (CC) and NPXS40036 (AC) HBCs */
    size_t cc_dst_len = (DNG_DELTA_CC_1360_DST_LEN > DNG_DELTA_CC_1320_DST_LEN)
                        ? (size_t)DNG_DELTA_CC_1360_DST_LEN : (size_t)DNG_DELTA_CC_1320_DST_LEN;
    size_t ac_dst_len = (DNG_DELTA_AC_1360_DST_LEN > DNG_DELTA_AC_1320_DST_LEN)
                        ? (size_t)DNG_DELTA_AC_1360_DST_LEN : (size_t)DNG_DELTA_AC_1320_DST_LEN;
    uintptr_t cc_dst = r_mmap(shell_pid, gadget, (cc_dst_len + 0xfffu) & ~0xfffu);
    uintptr_t ac_dst = r_mmap(shell_pid, gadget, (ac_dst_len + 0xfffu) & ~0xfffu);
    if (!cc_dst || !ac_dst) {
        slog("[hermes_ui] failed to mmap HBC dst buffers\n");
        return -1;
    }

    /* Pack cave + preludes + 3 chained deltas into one RWX cave (0x4000 bytes) */
    const size_t cave_sz = 0x4000u;
    uintptr_t cave = r_mmap(shell_pid, gadget, cave_sz);
    if (!cave) return -1;

    uint8_t *img = calloc(1, cave_sz);
    if (!img) return -1;
    memcpy(img, hermes_cave_bin, sizeof(hermes_cave_bin));

    /* Layout after cave code (at 0x1000): preludes + 3 aligned delta blobs */
    size_t off = 0x1000u;
    size_t pre_cc_off = off;
    size_t pre_cc_len = sizeof(PRELUDE_CC) - 1;
    memcpy(img + pre_cc_off, PRELUDE_CC, pre_cc_len + 1);
    off = (off + pre_cc_len + 1 + 15u) & ~15u;

    size_t pre_ac_off = off;
    size_t pre_ac_len = sizeof(PRELUDE_AC) - 1;
    memcpy(img + pre_ac_off, PRELUDE_AC, pre_ac_len + 1);
    off = (off + pre_ac_len + 1 + 15u) & ~15u;

    size_t d_cc1360_off = off;
    memcpy(img + d_cc1360_off, dng_delta_cc_1360, sizeof(dng_delta_cc_1360));
    off = (off + sizeof(dng_delta_cc_1360) + 15u) & ~15u;

    size_t d_cc1320_off = off;
    memcpy(img + d_cc1320_off, dng_delta_cc_1320, sizeof(dng_delta_cc_1320));
    off = (off + sizeof(dng_delta_cc_1320) + 15u) & ~15u;

    size_t d_ac1360_off = off;
    memcpy(img + d_ac1360_off, dng_delta_ac_1360, sizeof(dng_delta_ac_1360));
    off = (off + sizeof(dng_delta_ac_1360) + 15u) & ~15u;

    size_t d_ac1320_off = off;
    memcpy(img + d_ac1320_off, dng_delta_ac_1320, sizeof(dng_delta_ac_1320));
    off = (off + sizeof(dng_delta_ac_1320) + 15u) & ~15u;

    if (off > cave_sz) { free(img); return -1; }

    /* Wire delta dst pointers, built=0, kind (0=CC, 1=AC), and next chain */
    put64(img + d_cc1360_off + 8,  cc_dst);
    put64(img + d_cc1360_off + 24, 0);
    put64(img + d_cc1360_off + 72, cave + d_cc1320_off);
    img[d_cc1360_off + 80] = 0;

    put64(img + d_cc1320_off + 8,  cc_dst);
    put64(img + d_cc1320_off + 24, 0);
    put64(img + d_cc1320_off + 72, cave + d_ac1360_off);
    img[d_cc1320_off + 80] = 0;

    put64(img + d_ac1360_off + 8,  ac_dst);
    put64(img + d_ac1360_off + 24, 0);
    put64(img + d_ac1360_off + 72, cave + d_ac1320_off);
    img[d_ac1360_off + 80] = 1;

    put64(img + d_ac1320_off + 8,  ac_dst);
    put64(img + d_ac1320_off + 24, 0);
    put64(img + d_ac1320_off + 72, 0);
    img[d_ac1320_off + 80] = 1;

    /* Fill hermes_ctx header (matches caves/hermes_cave.c offsets!) */
    memcpy(img + 0x00, "DSCNGHB1", 8);
    put64(img + 0x08, cur_slot);
    put64(img + 0x10, cave + d_cc1360_off);

    /* buf_vt[4] at 0x30 */
    put64(img + 0x30, cave + HB_SYM_DNG_BUF_DTOR);
    put64(img + 0x38, cave + HB_SYM_DNG_BUF_DTOR);
    put64(img + 0x40, cave + HB_SYM_DNG_BUF_SIZE);
    put64(img + 0x48, cave + HB_SYM_DNG_BUF_DATA);

    /* shared_ctrl at 0x50 */
    put64(img + 0x50, 0);
    put64(img + 0x58, 0x40000000ULL);
    put64(img + 0x60, 0x40000000ULL);

    /* cc_buf (0x68) + cc_sh (0x80) */
    put64(img + 0x68, cave + 0x30);
    put64(img + 0x80, cave + 0x68);
    put64(img + 0x88, cave + 0x50);

    /* ac_buf (0x90) + ac_sh (0xa8) */
    put64(img + 0x90, cave + 0x30);
    put64(img + 0xa8, cave + 0x90);
    put64(img + 0xb0, cave + 0x50);

    /* pre_cc_buf (0xb8) + pre_cc_sh (0xd0) */
    put64(img + 0xb8, cave + 0x30);
    put64(img + 0xc0, pre_cc_len);
    put64(img + 0xc8, cave + pre_cc_off);
    put64(img + 0xd0, cave + 0xb8);
    put64(img + 0xd8, cave + 0x50);

    /* pre_ac_buf (0xe0) + pre_ac_sh (0xf8) */
    put64(img + 0xe0, cave + 0x30);
    put64(img + 0xe8, pre_ac_len);
    put64(img + 0xf0, cave + pre_ac_off);
    put64(img + 0xf8, cave + 0xe0);
    put64(img + 0x100, cave + 0x50);

    /* url_str at 0x108: libc++ SSO string "dng" */
    img[0x108] = (uint8_t)(3u << 1);
    img[0x109] = 'd'; img[0x10a] = 'n'; img[0x10b] = 'g';

    if (r_write(shell_pid, cave, img, cave_sz) != 0) {
        free(img);
        slog("[hermes_ui] failed to write hermes_cave\n");
        return -1;
    }
    free(img);

    int prot = kernel_get_vmem_protection(shell_pid, vslot, 8);
    kernel_set_vmem_protection(shell_pid, vslot, 8, prot | PROT_READ | PROT_WRITE);
    uint64_t new_slot = cave + HB_SYM_HOOK_EVAL_JS;
    int wr = r_write(shell_pid, vslot, &new_slot, 8);
    if (prot >= 0) kernel_set_vmem_protection(shell_pid, vslot, 8, prot);

    if (wr != 0) {
        slog("[hermes_ui] failed to patch vslot %#lx\n", (unsigned long)vslot);
        return -1;
    }

    slog("[hermes_ui] INSTALLED chainable Hermes hook vslot=%#lx -> %#lx (chained=%#lx)\n",
         (unsigned long)vslot, (unsigned long)new_slot, (unsigned long)cur_slot);
    return 0;
}
