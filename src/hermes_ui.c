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

/* Live React Go Live button prelude injected into NPXS40036 (rnps-action-cards) */
static const char PRELUDE_AC[] =
"(function(){"
"if(globalThis.__dngAC)return;globalThis.__dngAC=1;"
"globalThis.__dngVcInit=function(refs){"
"  try{"
"    if(globalThis.__dngGoLive)return;"
"    var RNS=refs[0],R=RNS['default']||RNS,UI=refs[1],J=refs[2],req=refs[3];"
"    var useChannel=refs[4]['default'],fs=(refs[5]['default']||{}).AC_ALLOW_FONT_SCALING;"
"    var RN=null;try{RN=req(0);}catch(e){}"
"    if(!RN||!RN.MenuListItemPS){var c=req.c||{};for(var k in c){var x=c[k]&&c[k].exports;if(x&&x.MenuListItemPS){RN=x;break;}}}"
"    if(!RN||!RN.MenuListItemPS)return;"
"    var MLI=RN.MenuListItemPS,Picker=RN.Picker,PopupCTA=UI.PopupCTA;"
"    var Q=['720p30','720p60','1080p30','1080p60'],API='http://127.0.0.1:8099/api/';"
"    function useStatus(){"
"      var s=R.useState(globalThis.__dngState||{state:'idle',paused:false,preset:3});"
"      var refresh=R.useCallback(function(){"
"        fetch(API+'status').then(function(r){return r.json();})"
"          .then(function(j){if(j&&j.state){globalThis.__dngState=j;s[1](j);}}).catch(function(){});"
"      },[]);"
"      R.useEffect(function(){refresh();var t=setInterval(refresh,2000);return function(){clearInterval(t);};},[refresh]);"
"      return [s[0],refresh];"
"    }"
"    function post(p,done){fetch(API+p,{method:'POST'}).then(function(){done();setTimeout(done,450);},done);}"
"    function DngGoLive(p){"
"      var ch=useChannel(),st=useStatus(),s=st[0],refresh=st[1];"
"      if(!ch||ch.channelType!=='DISCORD'||!ch.isChannelActive)return null;"
"      var live=(s.state==='live'||s.state==='connecting'),q=Q[s.preset]||Q[3];"
"      var vc=(typeof s.viewer_count==='number')?s.viewer_count:null;"
"      var status=s.state==='live'?((s.paused?'Paused':'\u25cf LIVE')+' \u00b7 '+q+(vc!==null?' \u00b7 '+vc+(vc===1?' viewer':' viewers'):''))"
"                :s.state==='connecting'?'Connecting\u2026':'Not streaming';"
"      var items=["
"        J.jsx(MLI.Button,{label:live?'Stop Go Live':'Go Live',icon:live?'share_screen_stop':'broadcast_live',"
"          testID:'dng-go-live-toggle',allowFontScaling:fs,onPress:function(){post('toggle',refresh);}},'toggle'),"
"        J.jsx(MLI.Button,{label:status,disabled:true,testID:'dng-go-live-status',allowFontScaling:fs},'status'),"
"        J.jsx(MLI.Dropdown,{label:'Stream Quality',value:s.preset,disabled:live,testID:'dng-go-live-quality',allowFontScaling:fs,"
"          onValueChange:function(v){post('preset?i='+v,refresh);},"
"          children:Q.map(function(t,i){return J.jsx(Picker.Item,{label:t,value:i,testID:'dng-quality-'+t},t);})},'quality')"
"      ];"
"      return J.jsx(PopupCTA,{style:p.style,icon:'share_screen',indicatorIcon:live?'active':'none',"
"        testID:'dng-go-live-cta-button',accessibilityLabel:'Discord Go Live',"
"        accessibilityLabelOnOpen:'Discord Go Live options',items:items,onOpen:refresh,"
"        tooltipProps:{allowFontScaling:fs,tooltip:{text:live?'Live on Discord':'Go Live',mode:'dark',"
"          tooltipPosition:'bottom',horizontalCollision:'fit',accessibilitySpeakable:false}}});"
"    }"
"    globalThis.__dngGoLive=DngGoLive;"
"  }catch(e){}"
"};"
"globalThis.__dngVcButtons=function(b,channelType){"
"  try{"
"    if(channelType!=='DISCORD'||!globalThis.__dngGoLive||!b||!b.length)return;"
"    var i=b.length-1;if(!b[i]||b[i].key!=='more')i=b.length;"
"    b.splice(i,0,{Component:globalThis.__dngGoLive,key:'dng-go-live'});"
"  }catch(e){}"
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

    /* Allocate destination buffer for rebuilt NPXS40036 (rnps-action-cards) HBC */
    static const struct { const uint8_t *blob; size_t sz; size_t dst_len; } AC_DELTAS[] = {
        { dng_delta_ac_1360, sizeof(dng_delta_ac_1360), (size_t)DNG_DELTA_AC_1360_DST_LEN },
        { dng_delta_ac_1342, sizeof(dng_delta_ac_1342), (size_t)DNG_DELTA_AC_1342_DST_LEN },
        { dng_delta_ac_1340, sizeof(dng_delta_ac_1340), (size_t)DNG_DELTA_AC_1340_DST_LEN },
        { dng_delta_ac_1320, sizeof(dng_delta_ac_1320), (size_t)DNG_DELTA_AC_1320_DST_LEN },
        { dng_delta_ac_1270, sizeof(dng_delta_ac_1270), (size_t)DNG_DELTA_AC_1270_DST_LEN },
        { dng_delta_ac_1220, sizeof(dng_delta_ac_1220), (size_t)DNG_DELTA_AC_1220_DST_LEN },
        { dng_delta_ac_1200, sizeof(dng_delta_ac_1200), (size_t)DNG_DELTA_AC_1200_DST_LEN },
    };
    const size_t n_deltas = sizeof(AC_DELTAS) / sizeof(AC_DELTAS[0]);
    size_t ac_dst_len = 0;
    for (size_t i = 0; i < n_deltas; i++) {
        if (AC_DELTAS[i].dst_len > ac_dst_len) ac_dst_len = AC_DELTAS[i].dst_len;
    }
    uintptr_t ac_dst = r_mmap(shell_pid, gadget, (ac_dst_len + 0xfffu) & ~0xfffu);
    if (!ac_dst) {
        slog("[hermes_ui] failed to mmap HBC dst buffer\n");
        return -1;
    }

    /* Pack cave + prelude + chained NPXS40036 deltas into one RWX cave (0x6000 bytes) */
    const size_t cave_sz = 0x6000u;
    uintptr_t cave = r_mmap(shell_pid, gadget, cave_sz);
    if (!cave) return -1;

    uint8_t *img = calloc(1, cave_sz);
    if (!img) return -1;
    memcpy(img, hermes_cave_bin, sizeof(hermes_cave_bin));

    /* Layout after cave code (at 0x1000): PRELUDE_AC + aligned delta blobs */
    size_t off = 0x1000u;
    size_t pre_ac_off = off;
    size_t pre_ac_len = sizeof(PRELUDE_AC) - 1;
    memcpy(img + pre_ac_off, PRELUDE_AC, pre_ac_len + 1);
    off = (off + pre_ac_len + 1 + 15u) & ~15u;

    size_t d_offs[8] = {0};
    for (size_t i = 0; i < n_deltas; i++) {
        d_offs[i] = off;
        if (off + AC_DELTAS[i].sz > cave_sz) { free(img); return -1; }
        memcpy(img + off, AC_DELTAS[i].blob, AC_DELTAS[i].sz);
        off = (off + AC_DELTAS[i].sz + 15u) & ~15u;
    }

    /* Wire delta dst pointers, built=0, kind=1 (AC), and next chain */
    for (size_t i = 0; i < n_deltas; i++) {
        put64(img + d_offs[i] + 8,  ac_dst);
        put64(img + d_offs[i] + 24, 0);
        put64(img + d_offs[i] + 72, (i + 1 < n_deltas) ? (cave + d_offs[i + 1]) : 0ULL);
        img[d_offs[i] + 80] = 1;
    }

    /* Fill hermes_ctx header (matches caves/hermes_cave.c offsets!) */
    memcpy(img + 0x00, "DSCNGHB1", 8);
    put64(img + 0x08, cur_slot);
    put64(img + 0x10, cave + d_offs[0]);

    /* buf_vt[4] at 0x30 */
    put64(img + 0x30, cave + HB_SYM_DNG_BUF_DTOR);
    put64(img + 0x38, cave + HB_SYM_DNG_BUF_DTOR);
    put64(img + 0x40, cave + HB_SYM_DNG_BUF_SIZE);
    put64(img + 0x48, cave + HB_SYM_DNG_BUF_DATA);

    /* shared_ctrl at 0x50 */
    put64(img + 0x50, 0);
    put64(img + 0x58, 0x40000000ULL);
    put64(img + 0x60, 0x40000000ULL);

    /* ac_buf (0x90) + ac_sh (0xa8) */
    put64(img + 0x90, cave + 0x30);
    put64(img + 0xa8, cave + 0x90);
    put64(img + 0xb0, cave + 0x50);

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
