#include "hermes_ui.h"
#include "caves_embed.h"
#include "hbc_patch.h"
#include "stream_log.h"

#include <ps5/kernel.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define AC_DST_CAP (12u * 1024u * 1024u) /* 12 MB RW buffer for dynamically rebuilt NPXS40036 */
#define OV_DST_CAP (4u  * 1024u * 1024u) /*  4 MB RW buffer for dynamically rebuilt NPXS40297 */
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
#define CTX_OV_DST_PTR  0x258u
#define CTX_OV_BUILT    0x260u
#define CTX_OV_DST_SZ   0x268u
#define CTX_OV_HASH     0x270u
#define CTX_OV_PATCH_VER 0x288u
#define OV_PATCH_VER    1u       /* bump whenever hbc_patch_overlay() output changes */
#define PRE_AC_OFF      0x1000u
#define PRE_OV_OFF      0x4000u
#define CAVE_SZ         0x8000u

static uintptr_t g_cave_addr = 0;
static uintptr_t g_ac_dst    = 0;
static uintptr_t g_ov_dst    = 0;

/* Zero-fill dst while SceShellUI is attached (PT_IO write). The live writer
 * (kernel_proc_copyin, page-table walk) can only write pages already backed by
 * private memory; a never-touched mmap has none, so every write to it failed. */
static int prefault_dst(pid_t pid, fn_remote_write_t r_write, uintptr_t dst, size_t cap, const char *label) {
    const size_t chunk = 0x40000u;
    uint8_t *zero = calloc(1, chunk);
    if (!zero) return -1;
    int rc = 0;
    for (size_t o = 0; o < cap && rc == 0; o += chunk)
        rc = r_write(pid, dst + o, zero, chunk);
    free(zero);
    slog("[hermes_ui] %s %s %#lx (%zu KiB)\n", rc == 0 ? "prefaulted" : "FAILED to prefault",
         label, (unsigned long)dst, cap / 1024u);
    return rc;
}

void hermes_ui_reset(void) {
    g_cave_addr = 0;
    g_ac_dst    = 0;
    g_ov_dst    = 0;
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
"    var PK=['topRight','topLeft','bottomRight','bottomLeft'],PL=['Top Right','Top Left','Bottom Right','Bottom Left'];"
"    var defOv={supported:true,enabled:true,pos:'topRight',show_self:true,chat_toasts:true};"
"    function useStatus(){"
"      var s=R.useState(globalThis.__dngState||{state:'idle',paused:false,preset:3});"
"      var refresh=R.useCallback(function(){"
"        fetch(API+'status').then(function(r){return r.json();})"
"          .then(function(j){if(j&&j.state){globalThis.__dngState=j;s[1](j);}}).catch(function(){});"
"      },[]);"
"      R.useEffect(function(){refresh();var t=setInterval(refresh,2000);return function(){clearInterval(t);};},[refresh]);"
"      return [s[0],refresh];"
"    }"
"    function useOverlay(){"
"      var o=R.useState(globalThis.__dngOvMenu||defOv);"
"      var refresh=R.useCallback(function(){"
"        fetch(API+'overlay').then(function(r){return r.json();})"
"          .then(function(j){if(j&&typeof j.enabled==='boolean'){globalThis.__dngOvMenu=j;o[1](j);}}).catch(function(){});"
"      },[]);"
"      R.useEffect(function(){refresh();var t=setInterval(refresh,2000);return function(){clearInterval(t);};},[refresh]);"
"      return [o[0],o[1],refresh];"
"    }"
"    function post(p,done){fetch(API+p,{method:'POST'}).then(function(){done();setTimeout(done,450);},done);}"
"    function DngGoLive(p){"
"      try{"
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
"      }catch(e){return null;}"
"    }"
"    function DngOverlay(p){"
"      try{"
"      var ch=useChannel(),st=useOverlay(),ov=st[0],setOv=st[1],refresh=st[2];"
"      if(!ch||ch.channelType!=='DISCORD'||!ch.isChannelActive||ov.supported===false)return null;"
"      function setOvField(qs,patch){"
"        var nxt=Object.assign({},ov,patch);globalThis.__dngOvMenu=nxt;setOv(nxt);"
"        post('overlay?'+qs,refresh);"
"      }"
"      var items=["
"        J.jsx(MLI.Button,{label:'Voice Overlay: '+(ov.enabled?'On':'Off'),icon:'voice',testID:'dng-ov-toggle',allowFontScaling:fs,"
"          onPress:function(){setOvField('enabled='+(ov.enabled?0:1),{enabled:!ov.enabled});}},'ov-toggle'),"
"        J.jsx(MLI.Dropdown,{label:'Overlay Position',value:Math.max(0,PK.indexOf(ov.pos||'topRight')),disabled:!ov.enabled,testID:'dng-ov-pos',allowFontScaling:fs,"
"          onValueChange:function(v){var k=PK[v]||PK[0];setOvField('pos='+k,{pos:k});},"
"          children:PL.map(function(t,i){return J.jsx(Picker.Item,{label:t,value:i,testID:'dng-ov-pos-'+i},t);})},'ov-pos'),"
"        J.jsx(MLI.Button,{label:'Show Myself: '+(ov.show_self?'On':'Off'),icon:'account_info',disabled:!ov.enabled,testID:'dng-ov-self',allowFontScaling:fs,"
"          onPress:function(){setOvField('show_self='+(ov.show_self?0:1),{show_self:!ov.show_self});}},'ov-self'),"
"        J.jsx(MLI.Button,{label:'Chat Popups: '+(ov.chat_toasts!==false?'On':'Off'),icon:'messages',disabled:!ov.enabled,testID:'dng-ov-chat',allowFontScaling:fs,"
"          onPress:function(){var nx=(ov.chat_toasts===false);setOvField('chat='+(nx?1:0),{chat_toasts:nx});}},'ov-chat')"
"      ];"
"      return J.jsx(PopupCTA,{style:p.style,icon:'voice',indicatorIcon:ov.enabled?'active':'none',"
"        testID:'dng-overlay-cta-button',accessibilityLabel:'Voice Overlay',"
"        accessibilityLabelOnOpen:'Voice Overlay options',items:items,onOpen:refresh,"
"        tooltipProps:{allowFontScaling:fs,tooltip:{text:'Voice Overlay',mode:'dark',"
"          tooltipPosition:'bottom',horizontalCollision:'fit',accessibilitySpeakable:false}}});"
"      }catch(e){return null;}"
"    }"
"    globalThis.__dngGoLive=DngGoLive;"
"    globalThis.__dngOverlay=DngOverlay;"
"  }catch(e){}"
"};"
"globalThis.__dngVcButtons=function(b,channelType){"
"  try{"
"    if(channelType!=='DISCORD'||!globalThis.__dngGoLive||!b||!b.length)return;"
"    var i=b.length-1;if(!b[i]||b[i].key!=='more')i=b.length;"
"    if(globalThis.__dngOverlay)b.splice(i,0,{Component:globalThis.__dngGoLive,key:'dng-go-live'},{Component:globalThis.__dngOverlay,key:'dng-overlay'});"
"    else b.splice(i,0,{Component:globalThis.__dngGoLive,key:'dng-go-live'});"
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
"  function dngSND(s){fetch(API+'diag?d='+encodeURIComponent(String(s).slice(0,180))).catch(function(){});}"
"  function dngGetDA(NM){try{return (NM&&NM.VshNMDiscordAccessor)||(globalThis.__dngNM&&globalThis.__dngNM.VshNMDiscordAccessor)||(globalThis.nativeModuleProxy&&globalThis.nativeModuleProxy.VshNMDiscordAccessor)||null;}catch(e){return null;}}"
"  function dngInstall(NM){"
"    var DA=dngGetDA(NM);if(!DA)return;"
"    if(DA.StartEventListener&&!DA.__dngSEL){DA.__dngSEL=1;globalThis.__dngEvtCbs=globalThis.__dngEvtCbs||[];var oSEL=DA.StartEventListener;DA.StartEventListener=function(){var a=[].slice.call(arguments);try{for(var i=0;i<a.length;i++){(function(idx){if(typeof a[idx]==='function'){globalThis.__dngEvtCbs.push(a[idx]);var oc=a[idx];a[idx]=function(){try{dngSND('EVT='+JSON.stringify([].slice.call(arguments)).slice(0,165));}catch(e){}return oc.apply(this,arguments);};}})(i);}}catch(e){}return oSEL.apply(DA,a);};dngSND('SEL wrapped early');}"
"    if(DA.GetAvailabilityInfo&&!DA.__dngGA){DA.__dngGA=1;var oGA=DA.GetAvailabilityInfo.bind(DA);DA.GetAvailabilityInfo=function(){try{oGA.apply(DA,arguments);}catch(e){}return Promise.resolve({isAvailable:true,available:true,isAvailableAccountLink:true,isAccountLinked:true,accountLinked:true,restrictedStatus:0,restriction:0,result:0,errorCode:0,isSignedIn:true,signedIn:true});};dngSND('GA override early');}"
"  }"
"  try{dngInstall(null);}catch(e){}"
"  setInterval(function(){"
"    if(busy)return;"
"    var NM=findNM();"
"    if(!NM)return;"
"    try{dngInstall(NM);}catch(e){}"
"    if(!globalThis.__dngDiag){globalThis.__dngDiag=1;try{"
"      var DA=NM.VshNMDiscordAccessor;"
"      if(DA){"
"        var probe=function(fn){if(typeof DA[fn]!=='function'){dngSND('P.'+fn+'=nofn');return;}var d=0;try{var r=DA[fn]({});if(r&&r.then){r.then(function(v){d=1;dngSND('P.'+fn+'=OK:'+JSON.stringify(v));},function(e){d=1;dngSND('P.'+fn+'=ERR');});setTimeout(function(){if(!d)dngSND('P.'+fn+'=PENDING');},2500);}else dngSND('P.'+fn+'=SYNC');}catch(e){dngSND('P.'+fn+'=THROW');}};"
"        probe('GetMyUserInfo');probe('UpdateAccountLinkStatus');probe('UpdateCsusStatus');"
"        if(DA.RetryConnection){try{DA.RetryConnection({});dngSND('Retry fired');}catch(e){}}"
"      }"
"    }catch(e){}}"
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

/* Live Discord voice overlay prelude injected into NPXS40297 (rnps-social-interaction-overlay).
 * Renders semi-transparent circular user avatars in the configured corner (default top-right),
 * speaking rings, mute/deafen badges, Go Live status pill, and in-game chat/DM popups. */
static const char PRELUDE_OV[] =
"(function(){"
"if(globalThis.__dngOV)return;globalThis.__dngOV=1;"
"var API='http://127.0.0.1:8099/api/overlay';"
"var defCfg={enabled:true,pos:'topRight',show_self:true,chat_toasts:true,in_game:false,"
"idle_opacity:0.45,other_idle_opacity:0.58,talk_opacity:0.95,stream_state:'idle',stream_paused:false,viewer_count:0,messages:[]};"
"globalThis.__dngOvInit=function(slots,req){"
"  try{"
"    if(globalThis.__dngOvRender||!slots||!slots.length)return;"
"    var R=null,J=null,CMCtx=null,RN=null;"
"    for(var i=0;i<slots.length;i++){"
"      var x=slots[i];if(!x)continue;"
"      var d=x['default']||x;"
"      if(!R&&d&&typeof d.useContext==='function'&&typeof d.useState==='function'&&typeof d.useEffect==='function')R=d;"
"      if(!J&&typeof x.jsx==='function')J=x;"
"      if(!CMCtx&&x.ChannelMemberContext)CMCtx=x.ChannelMemberContext;"
"    }"
"    if(typeof req==='function'){try{RN=req(1);}catch(e){}if(!RN||!RN.View){try{RN=req(0);}catch(e){}}}"
"    if(!R||!J||!CMCtx||!RN||!RN.View||!RN.Image)return;"
"    var View=RN.View,Image=RN.Image,Text=RN.Text,IconPS=RN.IconPS,Anim=RN.Animated,NM=RN.NativeModules;"
"    var FS=RN.FontSizePS||{};"
"    var fsVals=Object.keys(FS).map(function(k){return FS[k];}).filter(function(v){return typeof v==='number';}).sort(function(a,b){return a-b;});"
"    function pickFs(w){if(!fsVals.length)return undefined;var b=fsVals[0],bd=Math.abs(b-w);for(var i=1;i<fsVals.length;i++){var d=Math.abs(fsVals[i]-w);if(d<bd){b=fsVals[i];bd=d;}}return b;}"
"    var fsSm=pickFs(14),fsMd=pickFs(18),fsLg=pickFs(22);"
"    var NA=NM&&(NM.VshNMApplicationShellUINativeAppModule||NM.VshNMApplicationNativeAppModule);"
"    var AView=(Anim&&Anim.View&&Anim.Value&&Anim.timing)?Anim.View:null;"
"    function posStyle(pos,topVal){"
"      var s={position:'absolute',flexDirection:'column'};"
"      if(pos==='topLeft'){s.top=topVal;s.left=40;s.alignItems='flex-start';}"
"      else if(pos==='bottomLeft'){s.bottom=40;s.left=40;s.alignItems='flex-start';}"
"      else if(pos==='bottomRight'){s.bottom=40;s.right=40;s.alignItems='flex-end';}"
"      else{s.top=topVal;s.right=40;s.alignItems='flex-end';}"
"      return s;"
"    }"
"    globalThis.__dngOvRender=function(){"
"      try{"
"      var cm=R.useContext(CMCtx);"
"      var st=R.useState(globalThis.__dngOvCfg||defCfg),cfg=st[0],setCfg=st[1];"
"      var fg=R.useState(null),fgGame=fg[0],setFgGame=fg[1];"
"      var inGame=(fgGame!==null)?fgGame:!!cfg.in_game;"
"      var wantTop=inGame?40:128;"
"      var yRef=R.useRef?R.useRef(null):null;"
"      if(yRef&&!yRef.current&&AView)yRef.current=new Anim.Value(wantTop);"
"      R.useEffect(function(){"
"        if(yRef&&yRef.current&&AView){"
"          Anim.timing(yRef.current,{toValue:wantTop,duration:300,useNativeDriver:false}).start();"
"        }"
"      },[wantTop]);"
"      R.useEffect(function(){"
"        if(!NA||typeof NA.GetRunningAppList!=='function')return;"
"        var alive=true;"
"        function chk(){"
"          NA.GetRunningAppList().then(function(list){"
"            if(!alive||!list)return;"
"            var focused=false;"
"            for(var k in list){var a=list[k];if(a&&a.isFocused&&!a.suspended){focused=true;break;}}"
"            setFgGame(focused);"
"          }).catch(function(){});"
"        }"
"        chk();var t=setInterval(chk,400);"
"        return function(){alive=false;clearInterval(t);};"
"      },[]);"
"      R.useEffect(function(){"
"        var alive=true;"
"        function poll(){"
"          fetch(API).then(function(r){return r.json();}).then(function(j){"
"            if(alive&&j&&typeof j.enabled==='boolean'){globalThis.__dngOvCfg=j;setCfg(j);}"
"          }).catch(function(){});"
"        }"
"        poll();var t=setInterval(poll,1000);"
"        return function(){alive=false;clearInterval(t);};"
"      },[]);"
"      if(!cfg.enabled||!cm)return null;"
"      var ids=cm.memberIds||[],map=cm.members||{};"
"      var avatars=[];"
"      for(var i=0;i<ids.length;i++){"
"        var m=map[ids[i]];if(!m)continue;"
"        var me=!!m.isMe;"
"        if(!cfg.show_self&&me)continue;"
"        var talk=!!m.isTalking;"
"        var ms=m.discordMuteState||{};"
"        var deaf=!!(ms.isSelfDeaf||ms.isServerDeaf);"
"        var muted=!deaf&&!!(ms.isSelfMuted||ms.isServerMuted||ms.isPeerMuted);"
"        var op=talk?(me?(cfg.talk_opacity||0.95):1.0):(me?(cfg.idle_opacity||0.45):(cfg.other_idle_opacity||0.58));"
"        var ringCol=me?'#23a55a':'#3898ff';"
"        var ringBg=me?'rgba(35,165,90,0.24)':'rgba(56,152,255,0.24)';"
"        var url=m.discordAvatarUrl||'';"
"        var name=m.discordUserName||'?';"
"        var inner=url"
"          ?J.jsx(Image,{source:{uri:url},style:{width:48,height:48,borderRadius:24}},'img')"
"          :J.jsx(View,{style:{width:48,height:48,borderRadius:24,backgroundColor:'#5865F2',justifyContent:'center',alignItems:'center'},"
"              children:Text?J.jsx(Text,{style:{color:'#fff',fontSize:fsLg},children:name.charAt(0).toUpperCase()}):null},'init');"
"        var avChildren=[inner];"
"        if(deaf||muted){"
"          var bIcon=IconPS"
"            ?J.jsx(IconPS,{iconId:deaf?'sound_mute_status':'mic_mute_status',style:{width:14,height:14}})"
"            :(Text?J.jsx(Text,{style:{color:'#fff',fontSize:fsSm},children:deaf?'D':'M'}):null);"
"          if(bIcon)avChildren.push(J.jsx(View,{"
"            style:{position:'absolute',bottom:-2,right:-2,width:22,height:22,borderRadius:11,"
"                   backgroundColor:'#da373c',borderWidth:2,borderColor:'#111214',"
"                   justifyContent:'center',alignItems:'center'},"
"            children:bIcon"
"          },'mute'));"
"        }"
"        avatars.push(J.jsx(View,{"
"          style:{width:58,height:58,borderRadius:29,marginBottom:10,justifyContent:'center',alignItems:'center',"
"                 opacity:op,borderWidth:talk?3:2,"
"                 borderColor:talk?ringCol:'rgba(255,255,255,0.20)',"
"                 backgroundColor:talk?ringBg:'rgba(0,0,0,0.35)'},"
"          children:avChildren"
"        },'av_'+String(ids[i])));"
"      }"
"      var pill=null;"
"      if((cfg.stream_state==='live'||cfg.stream_state==='connecting')&&Text){"
"        var paused=!!cfg.stream_paused;"
"        var conn=(cfg.stream_state==='connecting');"
"        var vc=(typeof cfg.viewer_count==='number')?cfg.viewer_count:0;"
"        var lbl=conn?'LIVE...':(paused?'PAUSED':('LIVE'+(vc>0?' \u00b7 '+vc:'')));"
"        pill=J.jsx(View,{"
"          style:{flexDirection:'row',alignItems:'center',backgroundColor:'rgba(17,18,20,0.84)',"
"                 borderRadius:14,paddingHorizontal:10,paddingVertical:5,marginBottom:10,"
"                 borderWidth:1,borderColor:(paused||conn)?'rgba(240,178,50,0.6)':'rgba(242,63,66,0.7)'},"
"          children:["
"            IconPS?J.jsx(IconPS,{iconId:'broadcast_live',style:{width:16,height:16,marginRight:6,tintColor:(paused||conn)?'#f0b232':'#f23f42'}},'dot')"
"                  :J.jsx(View,{style:{width:8,height:8,borderRadius:4,backgroundColor:(paused||conn)?'#f0b232':'#f23f42',marginRight:6}},'dot'),"
"            J.jsx(Text,{style:{color:'#fff',fontSize:fsSm},children:lbl},'lbl')"
"          ]"
"        },'live_pill');"
"      }"
"      var toasts=[];"
"      if(cfg.chat_toasts!==false&&cfg.messages&&cfg.messages.length&&Text){"
"        for(var ti=0;ti<cfg.messages.length;ti++){"
"          var msg=cfg.messages[ti];if(!msg||!msg.text)continue;"
"          var an=msg.author||'Discord';"
"          var tav=J.jsx(View,{style:{width:28,height:28,borderRadius:14,backgroundColor:msg.dm?'#5865F2':'#2b2d31',justifyContent:'center',alignItems:'center'},"
"            children:IconPS?J.jsx(IconPS,{iconId:msg.dm?'messages':'3rd_party_discord_white',style:{width:16,height:16}})"
"                           :J.jsx(Text,{style:{color:'#fff',fontSize:fsSm},children:an.charAt(0).toUpperCase()})},'tic');"
"          toasts.push(J.jsx(View,{"
"            style:{maxWidth:360,flexDirection:'row',alignItems:'flex-start',backgroundColor:'rgba(17,18,20,0.86)',"
"                   borderRadius:12,paddingHorizontal:10,paddingVertical:8,marginBottom:8,"
"                   borderWidth:1,borderColor:msg.dm?'rgba(88,101,242,0.7)':'rgba(255,255,255,0.16)'},"
"            children:["
"              tav,"
"              J.jsx(View,{style:{marginLeft:8,flexShrink:1},children:["
"                J.jsx(Text,{style:{color:msg.dm?'#949cf7':'#fff',fontSize:fsSm},numberOfLines:1,"
"                  children:(msg.dm?'[DM] ':'')+an},'ta'),"
"                J.jsx(Text,{style:{color:'#dbdee1',fontSize:fsSm,marginTop:2},numberOfLines:2,children:msg.text},'tb')"
"              ]},'tc')"
"            ]"
"          },'msg_'+(msg.id||ti)));"
"        }"
"      }"
"      var isBottom=(cfg.pos==='bottomLeft'||cfg.pos==='bottomRight');"
"      var rows=[];"
"      if(isBottom){"
"        for(var k=0;k<toasts.length;k++)rows.push(toasts[k]);"
"        if(pill)rows.push(pill);"
"        for(var k=0;k<avatars.length;k++)rows.push(avatars[k]);"
"      }else{"
"        if(pill)rows.push(pill);"
"        for(var k=0;k<avatars.length;k++)rows.push(avatars[k]);"
"        for(var k=0;k<toasts.length;k++)rows.push(toasts[k]);"
"      }"
"      if(!rows.length)return null;"
"      var useA=!!(yRef&&yRef.current&&AView);"
"      var boxStyle=posStyle(cfg.pos,useA?yRef.current:wantTop);"
"      return J.jsx(View,{style:{position:'absolute',top:0,left:0,right:0,bottom:0},"
"        children:J.jsx(useA?AView:View,{style:boxStyle,children:rows})});"
"      }catch(e){return null;}"
"    };"
"  }catch(e){}"
"};"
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

static int overlay_app_present(void) {
    return access("/system_ex/rnps/apps/NPXS40297/manifest.json", F_OK) == 0;
}

static void enable_active_speaker_overlay(pid_t pid, fn_remote_read_t r_read, fn_remote_write_t r_write) {
    if (!overlay_app_present()) {
        slog("[hermes_ui] overlay: NPXS40297 not present on this FW — skipping\n");
        return;
    }
    uintptr_t base = kernel_dynlib_mapbase_addr(pid, 0);
    if (!base) return;

    /* Walk SceShellUI eboot segments: .text (X), .rodata (R), .data (RW). */
    uintptr_t p = base, text_end = 0, ro_end = 0, data_end = 0;
    const uintptr_t limit = base + 0x2000000u;
    while (p < limit) {
        int pr = kernel_get_vmem_protection(pid, p, 1);
        if (pr < 0) {
            if (!ro_end) { p += 0x4000u; continue; }
            break;
        }
        if (!text_end && !(pr & PROT_EXEC)) text_end = p;
        else if (text_end && !ro_end && (pr & PROT_WRITE)) ro_end = p;
        if (ro_end) data_end = p + 0x4000u;
        p += 0x4000u;
    }
    if (!text_end || !ro_end || data_end <= ro_end) {
        slog("[hermes_ui] overlay: could not map SceShellUI eboot segments (base=%#lx)\n", (unsigned long)base);
        return;
    }

    const char needle[] = "sceVoiceChatGetIsFeatureEnabled";
    const size_t nlen = sizeof(needle); /* includes NUL */
    const size_t chunk_sz = 0x40000u;
    uint8_t *buf = malloc(chunk_sz + nlen);
    if (!buf) return;

    /* 1. Find string address in .rodata */
    uintptr_t str_va = 0;
    for (uintptr_t a = text_end; a < ro_end && !str_va; a += chunk_sz) {
        size_t len = (ro_end - a > chunk_sz + nlen) ? (chunk_sz + nlen) : (size_t)(ro_end - a);
        if (r_read(pid, a, buf, len) != 0) continue;
        for (size_t i = 0; i + nlen <= len; i++) {
            if (buf[i] == 's' && memcmp(buf + i, needle, nlen) == 0) {
                str_va = a + i;
                break;
            }
        }
    }
    if (!str_va) {
        free(buf);
        slog("[hermes_ui] overlay: sceVoiceChatGetIsFeatureEnabled not found (older FW?)\n");
        return;
    }

    /* 2. Find {str_va, fn_va} entry in .data.rel.ro / .data */
    uintptr_t fn_va = 0;
    uint64_t want = (uint64_t)str_va;
    for (uintptr_t a = text_end; a < data_end && !fn_va; a += chunk_sz) {
        size_t len = (data_end - a > chunk_sz + 16) ? (chunk_sz + 16) : (size_t)(data_end - a);
        if (r_read(pid, a, buf, len) != 0) continue;
        for (size_t i = 0; i + 16 <= len; i += 8) {
            uint64_t v = 0;
            memcpy(&v, buf + i, 8);
            if (v == want) {
                uint64_t f = 0;
                memcpy(&f, buf + i + 8, 8);
                if (f >= base && f < text_end) {
                    fn_va = (uintptr_t)f;
                    break;
                }
            }
        }
    }
    free(buf);
    if (!fn_va) {
        slog("[hermes_ui] overlay: P/Invoke table entry for sceVoiceChatGetIsFeatureEnabled not found\n");
        return;
    }

    uint8_t cur[6] = {0};
    const uint8_t patch[6] = { 0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3 }; /* mov eax, 1; ret */
    if (r_read(pid, fn_va, cur, sizeof(cur)) != 0) return;
    if (memcmp(cur, patch, sizeof(patch)) == 0) {
        slog("[hermes_ui] overlay: sceVoiceChatGetIsFeatureEnabled already patched @%#lx\n", (unsigned long)fn_va);
        return;
    }
    if (cur[0] != 0x55 || cur[1] != 0x48 || cur[2] != 0x89 || cur[3] != 0xe5) {
        slog("[hermes_ui] overlay: unexpected prologue at %#lx (%02x %02x %02x %02x)\n",
             (unsigned long)fn_va, cur[0], cur[1], cur[2], cur[3]);
        return;
    }
    int prot = kernel_get_vmem_protection(pid, fn_va, sizeof(patch));
    kernel_set_vmem_protection(pid, fn_va, sizeof(patch), PROT_READ | PROT_WRITE | PROT_EXEC);
    int ok = (r_write(pid, fn_va, patch, sizeof(patch)) == 0);
    if (prot >= 0) kernel_set_vmem_protection(pid, fn_va, sizeof(patch), prot);
    slog("[hermes_ui] overlay: %s sceVoiceChatGetIsFeatureEnabled @%#lx (+%#lx)\n",
         ok ? "ENABLED" : "FAILED to patch", (unsigned long)fn_va, (unsigned long)(fn_va - base));
}

int hermes_ui_install(pid_t shell_pid, uintptr_t gadget,
                      fn_remote_mmap_rwx_t r_mmap,
                      fn_remote_read_t r_read,
                      fn_remote_write_t r_write) {
    enable_active_speaker_overlay(shell_pid, r_read, r_write);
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
        memcmp(probe, "DSCNGHB2", 8) == 0) {
        g_cave_addr = (uintptr_t)(cur_slot - HB_SYM_HOOK_EVAL_JS);
        uint64_t dst = 0, odst = 0;
        if (r_read(shell_pid, g_cave_addr + CTX_AC_DST_PTR, &dst, 8) == 0) g_ac_dst = (uintptr_t)dst;
        if (r_read(shell_pid, g_cave_addr + CTX_OV_DST_PTR, &odst, 8) == 0) g_ov_dst = (uintptr_t)odst;

        /* Refresh cave code if it differs (ShellUI is stopped here). */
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

        /* Refresh PRELUDE_AC (0x1000) and PRELUDE_OV (0x2800) if changed. */
        struct { const char *src; size_t len; size_t off; size_t sz_off; const char *name; } pres[2] = {
            { PRELUDE_AC, sizeof(PRELUDE_AC) - 1, PRE_AC_OFF, 0x98u,  "PRELUDE_AC" },
            { PRELUDE_OV, sizeof(PRELUDE_OV) - 1, PRE_OV_OFF, 0x2c0u, "PRELUDE_OV" },
        };
        for (int pi = 0; pi < 2; pi++) {
            uint64_t cur_len = 0;
            char *cur_pre = malloc(pres[pi].len + 1);
            int diff = 1;
            if (cur_pre && r_read(shell_pid, g_cave_addr + pres[pi].sz_off, &cur_len, 8) == 0 &&
                cur_len == (uint64_t)pres[pi].len &&
                r_read(shell_pid, g_cave_addr + pres[pi].off, cur_pre, pres[pi].len) == 0 &&
                memcmp(cur_pre, pres[pi].src, pres[pi].len) == 0) {
                diff = 0;
            }
            free(cur_pre);
            if (diff) {
                uint64_t nlen = (uint64_t)pres[pi].len;
                int ok = (r_write(shell_pid, g_cave_addr + pres[pi].off, pres[pi].src, pres[pi].len + 1) == 0 &&
                          r_write(shell_pid, g_cave_addr + pres[pi].sz_off, &nlen, 8) == 0);
                slog("[hermes_ui] %s %s (%zu B) at %#lx\n",
                     ok ? "refreshed" : "FAILED to refresh", pres[pi].name, pres[pi].len,
                     (unsigned long)(g_cave_addr + pres[pi].off));
            }
        }

        /* On every re-hook, map FRESH ac_dst/ov_dst buffers instead of reusing
         * the ones a prior (now-killed) instance allocated in SceShellUI. An
         * inherited buffer can have non-resident or reclaimed pages, so a later
         * write of the rebuilt NPXS40036 fails part-way -- the symptom is
         * "FAIL write patched HBC to ac_dst -- injecting prelude only" and no
         * Go Live button. A fresh mmap + full prefault is always writable; we
         * reset the built flag so the next poll rebuilds the patched bundle
         * into it. This supersedes the old patcher-version check (a fresh
         * buffer is always rebuilt with the current patcher anyway). The old
         * buffer is left to SceShellUI and reclaimed on reboot; this path runs
         * only when ps5-discord-ng.elf is re-run, so the leak is bounded. */
        {
            uintptr_t nd = r_mmap(shell_pid, gadget, AC_DST_CAP);
            if (nd && prefault_dst(shell_pid, r_write, nd, AC_DST_CAP, "ac_dst") == 0) {
                uint64_t zero = 0, ndst = (uint64_t)nd;
                r_write(shell_pid, g_cave_addr + CTX_DYN_BUILT, &zero, 8);
                r_write(shell_pid, g_cave_addr + CTX_AC_DST_PTR, &ndst, 8);
                g_ac_dst = nd;
            } else {
                slog("[hermes_ui] WARN: re-hook could not map a fresh ac_dst; keeping %#lx\n",
                     (unsigned long)g_ac_dst);
            }
        }
        if (g_ov_dst) {
            uintptr_t nd = r_mmap(shell_pid, gadget, OV_DST_CAP);
            if (nd && prefault_dst(shell_pid, r_write, nd, OV_DST_CAP, "ov_dst") == 0) {
                uint64_t zero = 0, ndst = (uint64_t)nd;
                r_write(shell_pid, g_cave_addr + CTX_OV_BUILT, &zero, 8);
                r_write(shell_pid, g_cave_addr + CTX_OV_DST_PTR, &ndst, 8);
                g_ov_dst = nd;
            }
        }

        slog("[hermes_ui] already installed at vslot=%#lx -> %#lx (cave=%#lx ac_dst=%#lx ov_dst=%#lx)\n",
             (unsigned long)vslot, (unsigned long)cur_slot,
             (unsigned long)g_cave_addr, (unsigned long)g_ac_dst, (unsigned long)g_ov_dst);
        return 0;
    }

    /* Upgrade smoothly from older DSCNGHB1 cave without reboot: unwrap its orig_eval. */
    {
        uintptr_t old_base = cur_slot & ~(uintptr_t)0xfffu;
        uint8_t old_magic[8] = {0};
        if (old_base && r_read(shell_pid, old_base, old_magic, 8) == 0 &&
            memcmp(old_magic, "DSCNGHB1", 8) == 0) {
            uint64_t orig_ev = 0;
            if (r_read(shell_pid, old_base + 0x08, &orig_ev, 8) == 0 && orig_ev) {
                slog("[hermes_ui] upgrading DSCNGHB1 cave @%#lx -> DSCNGHB2 (orig=%#lx)\n",
                     (unsigned long)old_base, (unsigned long)orig_ev);
                cur_slot = orig_ev;
            }
        }
    }

    /* Pre-allocate 12 MB RW buffer for NPXS40036 and 4 MB RW buffer for NPXS40297 */
    uintptr_t ac_dst = r_mmap(shell_pid, gadget, AC_DST_CAP);
    if (!ac_dst) {
        slog("[hermes_ui] failed to mmap 12 MB HBC dst buffer\n");
        return -1;
    }
    prefault_dst(shell_pid, r_write, ac_dst, AC_DST_CAP, "ac_dst");

    uintptr_t ov_dst = 0;
    if (overlay_app_present()) {
        ov_dst = r_mmap(shell_pid, gadget, OV_DST_CAP);
        if (!ov_dst) {
            slog("[hermes_ui] WARN: failed to mmap 4 MB overlay dst buffer\n");
        } else {
            prefault_dst(shell_pid, r_write, ov_dst, OV_DST_CAP, "ov_dst");
        }
    }

    /* Pack cave + JS preludes into one RWX cave (0x8000 bytes = 2 PS5 pages) */
    const size_t cave_sz = CAVE_SZ;
    _Static_assert(PRE_AC_OFF + sizeof(PRELUDE_AC) <= PRE_OV_OFF, "PRELUDE_AC overlaps PRELUDE_OV");
    _Static_assert(PRE_OV_OFF + sizeof(PRELUDE_OV) <= CAVE_SZ, "PRELUDE_OV exceeds 32KB hermes cave");
    uintptr_t cave = r_mmap(shell_pid, gadget, cave_sz);
    if (!cave) return -1;

    uint8_t *img = calloc(1, cave_sz);
    if (!img) return -1;
    memcpy(img, hermes_cave_bin, sizeof(hermes_cave_bin));

    /* JS preludes at 0x1000 (AC) and 0x4000 (OV) */
    size_t pre_ac_len = sizeof(PRELUDE_AC) - 1;
    size_t pre_ov_len = sizeof(PRELUDE_OV) - 1;
    memcpy(img + PRE_AC_OFF, PRELUDE_AC, pre_ac_len + 1);
    memcpy(img + PRE_OV_OFF, PRELUDE_OV, pre_ov_len + 1);

    /* Fill hermes_ctx header (matches caves/hermes_cave.c offsets!) */
    memcpy(img + 0x00, "DSCNGHB2", 8);
    put64(img + 0x08, cur_slot);
    put64(img + CTX_AC_DST_PTR, ac_dst);
    put64(img + CTX_OV_DST_PTR, ov_dst);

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
    put64(img + 0xa0, cave + PRE_AC_OFF);
    put64(img + 0xa8, cave + 0x90);
    put64(img + 0xb0, cave + 0x50);

    /* url_str at 0xb8: libc++ SSO string "dng" */
    img[0xb8] = (uint8_t)(3u << 1);
    img[0xb9] = 'd'; img[0xba] = 'n'; img[0xbb] = 'g';

    /* ov_buf (0x290) + ov_sh (0x2a8) */
    put64(img + 0x290, cave + 0x30);
    put64(img + 0x2a8, cave + 0x290);
    put64(img + 0x2b0, cave + 0x50);

    /* pre_ov_buf (0x2b8) + pre_ov_sh (0x2d0) */
    put64(img + 0x2b8, cave + 0x30);
    put64(img + 0x2c0, pre_ov_len);
    put64(img + 0x2c8, cave + PRE_OV_OFF);
    put64(img + 0x2d0, cave + 0x2b8);
    put64(img + 0x2d8, cave + 0x50);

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
    g_ov_dst    = ov_dst;
    slog("[hermes_ui] INSTALLED dynamic Hermes hook vslot=%#lx -> %#lx (chained=%#lx, ac_dst=%#lx, ov_dst=%#lx)\n",
         (unsigned long)vslot, (unsigned long)new_slot, (unsigned long)cur_slot,
         (unsigned long)ac_dst, (unsigned long)ov_dst);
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
                        int ov_rc = g_ov_dst ? hbc_patch_overlay(src, flen, &patched, &patched_len, msg, sizeof(msg)) : 0;
                        if (ov_rc == 1 && patched && patched_len <= OV_DST_CAP) {
                            int wr_ok = 1;
                            for (size_t o = 0; o < patched_len; ) {
                                size_t chunk = patched_len - o;
                                if (chunk > 0x40000u) chunk = 0x40000u;
                                if (r_write(shell_pid, g_ov_dst + o, patched + o, chunk) != 0) { wr_ok = 0; break; }
                                o += chunk;
                            }
                            if (wr_ok) {
                                uint64_t one = 1, dsz = (uint64_t)patched_len;
                                uint32_t pv = OV_PATCH_VER;
                                r_write(shell_pid, g_cave_addr + CTX_OV_PATCH_VER, &pv, 4);
                                r_write(shell_pid, g_cave_addr + CTX_OV_HASH, shash, 20);
                                r_write(shell_pid, g_cave_addr + CTX_OV_DST_SZ, &dsz, 8);
                                r_write(shell_pid, g_cave_addr + CTX_OV_BUILT, &one, 8);
                                reply = 5; /* OV READY */
                                slog("[hermes_ui] DYNAMICALLY PATCHED NPXS40297 overlay (hash=%s, src=%u, %s)\n",
                                     hstr, flen, msg);
                            } else {
                                slog("[hermes_ui] FAIL write patched NPXS40297 to ov_dst (hash=%s)\n", hstr);
                            }
                        } else if (ov_rc == -1) {
                            slog("[hermes_ui] WARN: NPXS40297 overlay patch failed (hash=%s, len=%u): %s\n",
                                 hstr, flen, msg);
                        } else {
                            add_skip_hash(shell_pid, r_read, r_write, shash);
                            slog("[hermes_ui] skipped non-target HBC (hash=%s, len=%u)\n", hstr, flen);
                        }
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
