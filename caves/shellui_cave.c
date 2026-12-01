/* Position-independent hook cave for SceShellUI (Sce.Vsh.DiscordAccessor.dll.sprx).
 * Compiled freestanding with prospero-clang -O2 -fPIE -fvisibility=hidden -fno-stack-protector.
 */
#include <stdint.h>
#include <stddef.h>

typedef void *(*fn_mono_domain_get)(void);
typedef void *(*fn_mono_string_new)(void *domain, const char *text);
typedef void (*fn_mono_gc_wbarrier)(void *ptr, void *value);
typedef void *(*fn_get_avail_orig)(void *self, void *arg1);
typedef int32_t (*fn_send_text_orig)(void *handle, void *mono_str);
typedef void (*fn_on_np_state)(void *self);

/* MonoString layout in Mono SGen (64-bit): +0x10 length (UTF-16), +0x14 chars[] */
struct mono_string {
    void *vtable;
    void *sync;
    int32_t length;
    uint16_t chars[1];
};

/* Shared context struct at offset 0 of the RWX cave. */
struct shellui_ctx {
    uint64_t magic;                 /* 0x00: "DSCNGSH2" */
    uint64_t da_base;               /* 0x08: Sce.Vsh.DiscordAccessor.dll.sprx base */
    uint64_t mono_domain_get;       /* 0x10 */
    uint64_t mono_string_new;       /* 0x18 */
    uint64_t mono_gc_wbarrier;      /* 0x20 */
    uint64_t orig_get_avail_tramp;  /* 0x28: trampoline to GetAvailabilityInfo */
    uint64_t orig_send_text_tramp;  /* 0x30: trampoline to sceMsgSendTextMessageDiscord */
    uint64_t fn_on_np_state;        /* 0x38: da_base + 0xf7b0 (onNpStateChangedAction) */

    /* Runtime state / counters */
    uint64_t last_accessor;         /* 0x40 */
    uint64_t started_accessor;      /* 0x48 */
    uint64_t cnt_is_signin;         /* 0x50 */
    uint64_t cnt_check_avail;       /* 0x58 */
    uint64_t cnt_get_avail;         /* 0x60 */
    uint64_t cnt_get_token;         /* 0x68 */
    uint64_t cnt_send_text;         /* 0x70 */

    /* Mode flags */
    uint32_t raw_mode;              /* 0x78: 1 = strip leading space from "token":" <raw>" */
    uint32_t csus_is_dword;         /* 0x7c: 0 = 13.20 (1B bool), 1 = 13.60 (4B RestrictedStatus) */

    /* Token config (NUL-terminated ASCII) */
    char token[256];                /* 0x80 */
    char token_type[32];            /* 0x180: "Bearer" or "" */
};

__attribute__((section(".ctx"), used))
volatile struct shellui_ctx g_ctx;

static inline void force_avail_fields(void *self) {
    uint8_t *p = (uint8_t *)self;
    if (!p) return;
    g_ctx.last_accessor = (uint64_t)p;
    *(uint8_t  *)(p + 0x1b4) = 1; /* server-config feature window open */
    *(int32_t  *)(p + 0x1b8) = 0; /* country-config result OK */
    *(uint8_t  *)(p + 0x1bc) = 1; /* IsAvailableAccountLink = true (bypass country gate) */
    *(int32_t  *)(p + 0x1c0) = 0; /* account-link result OK */
    *(uint8_t  *)(p + 0x1c4) = 1; /* IsAccountLinked = true */
    *(int32_t  *)(p + 0x1c8) = 0; /* restriction result OK */
    if (g_ctx.csus_is_dword)
        *(int32_t *)(p + 0x1cc) = 0; /* 13.60: RestrictedStatus.NoRestrictions (bypasses CSUS + age assurance) */
    else
        *(uint8_t *)(p + 0x1cc) = 0; /* 13.20: bool communicationSuspensionRestricted = false */
}

static inline void maybe_autostart(void *self) {
    if (!self || !g_ctx.fn_on_np_state) return;
    uint8_t *p = (uint8_t *)self;
    if (g_ctx.started_accessor != (uint64_t)p && *(int32_t *)(p + 0x1a0) == -1) {
        g_ctx.started_accessor = (uint64_t)p;
        fn_on_np_state trigger = (fn_on_np_state)g_ctx.fn_on_np_state;
        trigger(self);
    }
}

/* Hook 1: MessagesAccessorImpl.IsSignin (13.20 0x15a80) */
__attribute__((used))
uint8_t hook_is_signin(void *self) {
    if (self) g_ctx.last_accessor = (uint64_t)self;
    g_ctx.cnt_is_signin++;
    return 1;
}

/* Hook 2: MessagesAccessorImpl.CheckAvailability (13.20 0x7410) */
__attribute__((used))
uint8_t hook_check_avail(void *self, void *cancel_tok) {
    (void)cancel_tok;
    g_ctx.cnt_check_avail++;
    force_avail_fields(self);
    return 1;
}

/* Hook 3: MessagesAccessorImpl.GetAvailabilityInfo (13.20 0x12940) */
__attribute__((used))
void *hook_get_avail(void *self, void *arg1) {
    g_ctx.cnt_get_avail++;
    force_avail_fields(self);
    maybe_autostart(self);
    fn_get_avail_orig orig = (fn_get_avail_orig)g_ctx.orig_get_avail_tramp;
    return orig(self, arg1);
}

/* Hook 4 & 5: GetAccountLinkStatus (0xfd50) & GetCsusStatus (0x101e0) */
__attribute__((used))
void hook_keep_alive(void *self) {
    force_avail_fields(self);
    maybe_autostart(self);
}

/* Hook 6: MessagesAccessorImpl.GetDiscordAccessToken (13.20 0xab40) */
__attribute__((used))
void hook_get_token(void *self, void *cancel_tok) {
    (void)cancel_tok;
    g_ctx.cnt_get_token++;
    if (!self) return;
    g_ctx.last_accessor = (uint64_t)self;

    fn_mono_domain_get dom_get = (fn_mono_domain_get)g_ctx.mono_domain_get;
    fn_mono_string_new str_new = (fn_mono_string_new)g_ctx.mono_string_new;
    fn_mono_gc_wbarrier wb     = (fn_mono_gc_wbarrier)g_ctx.mono_gc_wbarrier;

    void *dom = dom_get();
    void *m_tok  = str_new(dom, (const char *)g_ctx.token);
    void *m_type = str_new(dom, (const char *)g_ctx.token_type);

    uint8_t *p = (uint8_t *)self;
    wb(p + 0xb0, m_tok);
    wb(p + 0xb8, m_type);

    /* Far-future UTC DateTime (2099-01-01T00:00:00Z, kind=Utc bit 62 set) */
    *(uint64_t *)(p + 0x1a8) = 0x4931257c3a820000ULL;
    *(int32_t  *)(p + 0x1a0) = 0; /* token result OK */
}

/* Hook 7: MsgApi.sceMsgSendTextMessageDiscord (13.20 0x55f00)
 * In raw_mode, strips the leading space in `"token":" <raw>"` caused by
 * String.Concat("", " ", token).
 */
__attribute__((used))
int32_t hook_send_text(void *handle, struct mono_string *msg) {
    g_ctx.cnt_send_text++;
    if (g_ctx.raw_mode && msg && msg->length >= 10 && msg->length < 3800) {
        int32_t len = msg->length;
        static const char needle[11] = "\"token\":\" ";
        int found = -1;
        for (int i = 0; i <= len - 10; i++) {
            int ok = 1;
            for (int j = 0; j < 10; j++) {
                if (msg->chars[i + j] != (uint16_t)(uint8_t)needle[j]) {
                    ok = 0;
                    break;
                }
            }
            if (ok) { found = i + 9; break; }
        }
        if (found >= 0) {
            char tmp[3840];
            int out = 0;
            for (int i = 0; i < len && out < (int)sizeof(tmp) - 1; i++) {
                if (i == found) continue;
                tmp[out++] = (char)(msg->chars[i] & 0x7f);
            }
            tmp[out] = '\0';
            fn_mono_domain_get dom_get = (fn_mono_domain_get)g_ctx.mono_domain_get;
            fn_mono_string_new str_new = (fn_mono_string_new)g_ctx.mono_string_new;
            msg = (struct mono_string *)str_new(dom_get(), tmp);
        }
    }
    fn_send_text_orig orig = (fn_send_text_orig)g_ctx.orig_send_text_tramp;
    return orig(handle, msg);
}
