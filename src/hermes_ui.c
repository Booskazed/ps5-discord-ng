#include "hermes_ui.h"
#include "caves_embed.h"
#include "hbc_patch.h"
#include "stream_log.h"

#include <ps5/kernel.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#define AC_DST_CAP (12u * 1024u * 1024u) /* 12 MB RW buffer for dynamically rebuilt NPXS40036 */
#define SKIP_MAX   16u

/* Context offsets matching caves/hermes_cave.c */
#define CTX_AC_DST_PTR  0x010u
#define CTX_REQ_STATUS  0x0d0u
#define CTX_REQ_SRC_PTR 0x0d8u
#define CTX_REQ_SRC_SZ  0x0e0u
#define CTX_DYN_BUILT   0x0e8u
#define CTX_DYN_DST_SZ  0x0f0u
#define CTX_DYN_HASH    0x0f8u
#define CTX_SKIP_COUNT  0x110u
#define CTX_PATCH_VER   0x114u   /* hermes_ctx.pad0: hbc_patch version that built ac_dst */
#define HBC_PATCH_VER   3u       /* bump whenever hbc_patch_voice_chat() output changes */
#define CTX_SKIP_HASHES 0x118u

static uintptr_t g_cave_addr = 0;
static uintptr_t g_ac_dst    = 0;

/* Zero-fill ac_dst while SceShellUI is attached (PT_IO write). The live writer
 * (kernel_proc_copyin, page-table walk) can only write pages already backed by
 * private memory; a never-touched mmap has none, so every write to it failed. */
static int prefault_ac_dst(pid_t pid, fn_remote_write_t r_write, uintptr_t dst) {
    const size_t chunk = 0x40000u;
    uint8_t *zero = calloc(1, chunk);
    if (!zero) return -1;
    int rc = 0;
    for (size_t o = 0; o < AC_DST_CAP && rc == 0; o += chunk)
        rc = r_write(pid, dst + o, zero, chunk);
    free(zero);
    slog("[hermes_ui] %s ac_dst %#lx (%u KiB)\n", rc == 0 ? "prefaulted" : "FAILED to prefault",
         (unsigned long)dst, AC_DST_CAP / 1024u);
    return rc;
}

void hermes_ui_reset(void) {
    g_cave_addr = 0;
    g_ac_dst    = 0;
}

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

/* Live React Go Live button prelude injected into NPXS40036 (rnps-action-cards).
 * Receives (allEnvSlots, useChannelIdx) from the dynamically patched More factory
 * and resolves React, UI lib (PopupCTA), jsx-runtime, webpack require, and
 * AC_ALLOW_FONT_SCALING by duck-typing — zero hardcoded slot indices! */
static const char PRELUDE_AC[] =
"(function(){"
"if(globalThis.__dngAC)return;globalThis.__dngAC=1;"
"globalThis.__dngVcInit=function(slots,chIdx){"
"  try{"
"    if(globalThis.__dngGoLive||!slots||!slots.length)return;"
"    var R=null,UI=null,J=null,req=null,fs=true;"
"    var ucMod=slots[chIdx],useChannel=ucMod&&(ucMod['default']||ucMod);"
"    for(var i=0;i<slots.length;i++){"
"      var x=slots[i];if(!x)continue;"
"      var d=x['default']||x;"
"      if(!R&&d&&typeof d.useState==='function'&&typeof d.useEffect==='function'&&typeof d.useCallback==='function')R=d;"
"      if(!UI&&x.PopupCTA)UI=x;"
"      if(!J&&typeof x.jsx==='function')J=x;"
"      if(!req&&typeof x==='function'&&x.c)req=x;"
"      if(d&&typeof d.AC_ALLOW_FONT_SCALING==='boolean')fs=d.AC_ALLOW_FONT_SCALING;"
"    }"
"    if(!R||!UI||!J||!req||typeof useChannel!=='function')return;"
"    var RN=null;try{RN=req(0);}catch(e){}"
"    if(!RN||!RN.MenuListItemPS){var c=req.c||{};for(var k in c){var m=c[k]&&c[k].exports;if(m&&m.MenuListItemPS){RN=m;break;}}}"
"    if(!RN||!RN.MenuListItemPS)return;"
"    if(RN.NativeModules)globalThis.__dngNM=RN.NativeModules;"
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
"(function(){"
"  if(globalThis.__dngVcPoll)return;globalThis.__dngVcPoll=1;"
"  var API='http://127.0.0.1:8099/api/',lastSeq=0,busy=false,modId=null,rid=1;"
"  function findNM(){"
"    if(globalThis.__dngNM)return globalThis.__dngNM;"
"    var b=globalThis.base_dll,c=b&&b.c;"
"    if(c){for(var k in c){var m=c[k]&&c[k].exports;if(m&&m.NativeModules&&m.NativeModules.VshNMDiscordAccessor){globalThis.__dngNM=m.NativeModules;return m.NativeModules;}}}"
"    return globalThis.nativeModuleProxy||null;"
"  }"
"  function getUid(NM){"
"    if(NM&&NM.VshNMUserModule&&NM.VshNMUserModule.GetForegroundUserId)return NM.VshNMUserModule.GetForegroundUserId().then(function(r){return (typeof r==='number')?r:(r&&typeof r.userId==='number'?r.userId:-1);},function(){return -1;});"
"    return Promise.resolve(-1);"
"  }"
"  function ack(seq,ok,err){fetch(API+'vc_cmd/ack?seq='+seq+'&ok='+(ok?1:0)+(err?'&err='+encodeURIComponent(String(err)):''),{method:'POST'}).catch(function(){});}"
"  setInterval(function(){"
"    if(busy)return;"
"    var NM=findNM();"
"    if(!NM)return;"
"    fetch(API+'vc_cmd').then(function(r){return r.json();}).then(function(c){"
"      if(!c||!c.action||c.seq<=lastSeq||busy)return;"
"      if(c.action==='join'&&NM.VshNMDiscordAccessor){"
"        busy=true;lastSeq=c.seq;"
"        var DA=NM.VshNMDiscordAccessor;"
"        var p=(modId!==null)?Promise.resolve(modId):getUid(NM).then(function(u){return DA.InitializeModule({userId:u});}).then(function(m){modId=m;return m;});"
"        p.then(function(m){return DA.JoinVoiceChat({moduleId:m,requestId:++rid},{guildId:c.guild_id||'',channelId:c.channel_id,entryPoint:'ps5:join-discord:action-card-host-app:server-info'});})"
"         .then(function(){busy=false;ack(c.seq,1,'');},function(e){busy=false;modId=null;ack(c.seq,0,(e&&(e.code||e.message))||e);});"
"      }else if(c.action==='leave'&&NM.VshNMVoiceChat){"
"        busy=true;lastSeq=c.seq;"
"        getUid(NM).then(function(u){return NM.VshNMVoiceChat.requestAction({type:'leaveDiscordParty',data:{userId:u}});})"
"         .then(function(){busy=false;ack(c.seq,1,'');},function(e){busy=false;ack(c.seq,0,(e&&(e.code||e.message))||e);});"
"      }"
"    }).catch(function(){});"
"  },1500);"
"})();"
"})();";

static inline void put64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }

static void fmt_hash_short(const uint8_t h[20], char out[17]) {
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 8; i++) {
        out[2 * i]     = hex[h[i] >> 4];
        out[2 * i + 1] = hex[h[i] & 0xf];
    }
    out[16] = '\0';
}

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
        g_cave_addr = (uintptr_t)(cur_slot - HB_SYM_HOOK_EVAL_JS);
        uint64_t dst = 0;
        if (r_read(shell_pid, g_cave_addr + CTX_AC_DST_PTR, &dst, 8) == 0) {
            g_ac_dst = (uintptr_t)dst;
        }
        /* A cave left by an older build keeps running its old code. Refresh the code
         * (never the shared ctx) when it differs; ShellUI is attached and stopped here,
         * and the hook entry offset is the same in every build. */
        const size_t code_off = HB_SYM_DNG_BUF_DTOR;
        const size_t code_len = sizeof(hermes_cave_bin) - code_off;
        uint8_t *live = malloc(code_len);
        if (live && r_read(shell_pid, g_cave_addr + code_off, live, code_len) == 0 &&
            memcmp(live, hermes_cave_bin + code_off, code_len) != 0) {
            int ok = r_write(shell_pid, g_cave_addr + code_off, hermes_cave_bin + code_off, code_len) == 0;
            slog("[hermes_ui] %s stale cave code at %#lx\n", ok ? "refreshed" : "FAILED to refresh",
                 (unsigned long)g_cave_addr);
        }
        free(live);
        /* Also refresh PRELUDE_AC at cave+0x1000 (and its length at cave+0x98) if changed. */
        {
            const size_t pre_off = 0x1000u;
            const size_t pre_len = sizeof(PRELUDE_AC) - 1;
            if (pre_off + pre_len + 1 <= 0x4000u) {
                uint64_t cur_len = 0;
                char *cur_pre = malloc(pre_len + 1);
                int diff = 1;
                if (cur_pre && r_read(shell_pid, g_cave_addr + 0x98, &cur_len, 8) == 0 &&
                    cur_len == (uint64_t)pre_len &&
                    r_read(shell_pid, g_cave_addr + pre_off, cur_pre, pre_len) == 0 &&
                    memcmp(cur_pre, PRELUDE_AC, pre_len) == 0) {
                    diff = 0;
                }
                free(cur_pre);
                if (diff) {
                    uint64_t nlen = (uint64_t)pre_len;
                    int ok = (r_write(shell_pid, g_cave_addr + pre_off, PRELUDE_AC, pre_len + 1) == 0 &&
                              r_write(shell_pid, g_cave_addr + 0x98, &nlen, 8) == 0);
                    slog("[hermes_ui] %s PRELUDE_AC (%zu B) at %#lx\n",
                         ok ? "refreshed" : "FAILED to refresh", pre_len, (unsigned long)(g_cave_addr + pre_off));
                }
            }
        }
        /* ac_dst is never rewritten while it holds a built bundle: Hermes runtimes
         * execute straight from it. A bundle built by an older patcher goes into a
         * fresh buffer instead (the old one stays mapped for runtimes still using it). */
        uint64_t built = 0;
        uint32_t ver = 0;
        r_read(shell_pid, g_cave_addr + CTX_DYN_BUILT, &built, 8);
        r_read(shell_pid, g_cave_addr + CTX_PATCH_VER, &ver, 4);
        if (built == 1 && ver != HBC_PATCH_VER) {
            uintptr_t nd = r_mmap(shell_pid, gadget, AC_DST_CAP);
            if (nd && prefault_ac_dst(shell_pid, r_write, nd) == 0) {
                uint64_t zero = 0, ndst = (uint64_t)nd;
                r_write(shell_pid, g_cave_addr + CTX_DYN_BUILT, &zero, 8);
                r_write(shell_pid, g_cave_addr + CTX_AC_DST_PTR, &ndst, 8);
                slog("[hermes_ui] bundle in %#lx was built by patcher v%u; rebuilding into %#lx\n",
                     (unsigned long)g_ac_dst, ver, (unsigned long)nd);
                g_ac_dst = nd;
            }
        } else if (g_ac_dst && built != 1) {
            prefault_ac_dst(shell_pid, r_write, g_ac_dst);   /* older builds never did */
        }
        slog("[hermes_ui] already installed at vslot=%#lx -> %#lx (cave=%#lx ac_dst=%#lx)\n",
             (unsigned long)vslot, (unsigned long)cur_slot,
             (unsigned long)g_cave_addr, (unsigned long)g_ac_dst);
        return 0;
    }

    /* Pre-allocate 12 MB RW buffer for dynamically rebuilt NPXS40036 HBC */
    uintptr_t ac_dst = r_mmap(shell_pid, gadget, AC_DST_CAP);
    if (!ac_dst) {
        slog("[hermes_ui] failed to mmap 12 MB HBC dst buffer\n");
        return -1;
    }
    prefault_ac_dst(shell_pid, r_write, ac_dst);

    /* Pack cave + JS prelude into one RWX cave (0x4000 bytes = 1 PS5 page) */
    const size_t cave_sz = 0x4000u;
    _Static_assert(0x1000u + sizeof(PRELUDE_AC) <= 0x4000u, "PRELUDE_AC exceeds 16KB hermes cave");
    uintptr_t cave = r_mmap(shell_pid, gadget, cave_sz);
    if (!cave) return -1;

    uint8_t *img = calloc(1, cave_sz);
    if (!img) return -1;
    memcpy(img, hermes_cave_bin, sizeof(hermes_cave_bin));

    /* JS prelude at 0x1000 */
    size_t pre_ac_off = 0x1000u;
    size_t pre_ac_len = sizeof(PRELUDE_AC) - 1;
    if (pre_ac_off + pre_ac_len + 1 > cave_sz) { free(img); return -1; }
    memcpy(img + pre_ac_off, PRELUDE_AC, pre_ac_len + 1);

    /* Fill hermes_ctx header (matches caves/hermes_cave.c offsets!) */
    memcpy(img + 0x00, "DSCNGHB1", 8);
    put64(img + 0x08, cur_slot);
    put64(img + CTX_AC_DST_PTR, ac_dst);

    /* buf_vt[4] at 0x30 */
    put64(img + 0x30, cave + HB_SYM_DNG_BUF_DTOR);
    put64(img + 0x38, cave + HB_SYM_DNG_BUF_DTOR);
    put64(img + 0x40, cave + HB_SYM_DNG_BUF_SIZE);
    put64(img + 0x48, cave + HB_SYM_DNG_BUF_DATA);

    /* shared_ctrl at 0x50 */
    put64(img + 0x50, 0);
    put64(img + 0x58, 0x40000000ULL);
    put64(img + 0x60, 0x40000000ULL);

    /* ac_buf (0x68) + ac_sh (0x80) */
    put64(img + 0x68, cave + 0x30);
    put64(img + 0x80, cave + 0x68);
    put64(img + 0x88, cave + 0x50);

    /* pre_ac_buf (0x90) + pre_ac_sh (0xa8) */
    put64(img + 0x90, cave + 0x30);
    put64(img + 0x98, pre_ac_len);
    put64(img + 0xa0, cave + pre_ac_off);
    put64(img + 0xa8, cave + 0x90);
    put64(img + 0xb0, cave + 0x50);

    /* url_str at 0xb8: libc++ SSO string "dng" */
    img[0xb8] = (uint8_t)(3u << 1);
    img[0xb9] = 'd'; img[0xba] = 'n'; img[0xbb] = 'g';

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

    g_cave_addr = cave;
    g_ac_dst    = ac_dst;
    slog("[hermes_ui] INSTALLED dynamic Hermes hook vslot=%#lx -> %#lx (chained=%#lx, ac_dst=%#lx)\n",
         (unsigned long)vslot, (unsigned long)new_slot, (unsigned long)cur_slot, (unsigned long)ac_dst);
    return 0;
}

static void add_skip_hash(pid_t shell_pid, fn_remote_read_t r_read, fn_remote_write_t r_write,
                          const uint8_t shash[20]) {
    uint32_t cnt = 0;
    if (r_read(shell_pid, g_cave_addr + CTX_SKIP_COUNT, &cnt, 4) != 0) return;
    if (cnt >= SKIP_MAX) return;
    r_write(shell_pid, g_cave_addr + CTX_SKIP_HASHES + cnt * 20u, shash, 20);
    cnt++;
    r_write(shell_pid, g_cave_addr + CTX_SKIP_COUNT, &cnt, 4);
}

void hermes_ui_poll(pid_t shell_pid, fn_remote_read_t r_read, fn_remote_write_t r_write) {
    if (!g_cave_addr || !g_ac_dst) return;

    uint64_t req_hdr[3] = {0};
    if (r_read(shell_pid, g_cave_addr + CTX_REQ_STATUS, req_hdr, sizeof(req_hdr)) != 0) return;
    if (req_hdr[0] != 1) return; /* Not pending */

    uintptr_t src_ptr = (uintptr_t)req_hdr[1];
    size_t    src_sz  = (size_t)req_hdr[2];
    uint64_t  reply   = 3; /* Default: skip */

    uint8_t hbc_hdr[128];
    if (src_ptr && src_sz >= 148 && r_read(shell_pid, src_ptr, hbc_hdr, sizeof(hbc_hdr)) == 0) {
        uint32_t flen = (uint32_t)hbc_hdr[32] | ((uint32_t)hbc_hdr[33] << 8) |
                        ((uint32_t)hbc_hdr[34] << 16) | ((uint32_t)hbc_hdr[35] << 24);
        const uint8_t *shash = hbc_hdr + 12;
        char hstr[17];
        fmt_hash_short(shash, hstr);

        if (flen >= 148 && flen <= src_sz && flen <= 64u * 1024u * 1024u) {
            uint8_t *src = (uint8_t *)malloc(flen);
            if (src) {
                int rd_ok = 1;
                for (size_t o = 0; o < flen; ) {
                    size_t chunk = flen - o;
                    if (chunk > 0x40000u) chunk = 0x40000u;
                    if (r_read(shell_pid, src_ptr + o, src + o, chunk) != 0) { rd_ok = 0; break; }
                    o += chunk;
                }
                if (rd_ok) {
                    uint8_t *patched = NULL;
                    size_t patched_len = 0;
                    char msg[160] = {0};
                    int rc = hbc_patch_voice_chat(src, flen, &patched, &patched_len, msg, sizeof(msg));
                    if (rc == 1 && patched && patched_len <= AC_DST_CAP) {
                        int wr_ok = 1;
                        for (size_t o = 0; o < patched_len; ) {
                            size_t chunk = patched_len - o;
                            if (chunk > 0x40000u) chunk = 0x40000u;
                            if (r_write(shell_pid, g_ac_dst + o, patched + o, chunk) != 0) { wr_ok = 0; break; }
                            o += chunk;
                        }
                        if (wr_ok) {
                            uint64_t one = 1, dsz = (uint64_t)patched_len;
                            uint32_t pv = HBC_PATCH_VER;
                            r_write(shell_pid, g_cave_addr + CTX_PATCH_VER, &pv, 4);
                            r_write(shell_pid, g_cave_addr + CTX_DYN_HASH, shash, 20);
                            r_write(shell_pid, g_cave_addr + CTX_DYN_DST_SZ, &dsz, 8);
                            r_write(shell_pid, g_cave_addr + CTX_DYN_BUILT, &one, 8);
                            reply = 2; /* READY */
                            slog("[hermes_ui] DYNAMICALLY PATCHED NPXS40036 (hash=%s, src=%u, %s)\n",
                                 hstr, flen, msg);
                        } else {
                            reply = 4; /* prelude-only fallback */
                            slog("[hermes_ui] FAIL write patched HBC to ac_dst (hash=%s) — injecting prelude only\n", hstr);
                        }
                    } else if (rc == 1) {
                        reply = 4; /* prelude-only fallback */
                        slog("[hermes_ui] WARN: patched NPXS40036 is %zu bytes, over the %u KiB buffer (hash=%s, src=%u) — injecting prelude only\n",
                             patched_len, AC_DST_CAP / 1024u, hstr, flen);
                    } else if (rc == 0) {
                        add_skip_hash(shell_pid, r_read, r_write, shash);
                        slog("[hermes_ui] skipped non-AC HBC (hash=%s, len=%u)\n", hstr, flen);
                    } else {
                        reply = 4; /* prelude-only fallback */
                        slog("[hermes_ui] WARN: NPXS40036 dynamic patch failed (hash=%s, len=%u): %s — injecting prelude only\n",
                             hstr, flen, msg);
                    }
                    free(patched);
                } else {
                    slog("[hermes_ui] FAIL read HBC from SceShellUI @%#lx (len=%u)\n",
                         (unsigned long)src_ptr, flen);
                }
                free(src);
            }
        } else {
            add_skip_hash(shell_pid, r_read, r_write, shash);
            slog("[hermes_ui] skipped HBC with unusable length (hash=%s, len=%u, buf=%zu)\n", hstr, flen, src_sz);
        }
    }

    r_write(shell_pid, g_cave_addr + CTX_REQ_STATUS, &reply, 8);
}
