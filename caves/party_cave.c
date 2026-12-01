/* Position-independent hook cave for ScePartyDaemon (NPXS40109/eboot.bin).
 * Compiled freestanding with prospero-clang -O2 -fPIC -fno-stack-protector.
 */
#include <stdint.h>
#include <stddef.h>

typedef void (*fn_on_csus_resp)(void *req, uint64_t req_id, int32_t err, uint8_t restricted);
typedef void (*fn_on_csus_resp_ptr)(void *req, uint64_t req_id, int32_t err, const void *restricted_struct);
typedef void *(*fn_str_assign_heap)(void *str_obj, uint64_t len, const char *src);
typedef uint64_t (*fn_get_cur_sec)(void);
typedef int32_t (*fn_get_user_ctx_orig)(void *core, uint32_t user_id, uint64_t *out);

struct party_ctx {
    uint64_t magic;                 /* 0x00: "DSCNGPD1" */
    uint64_t pd_base;               /* 0x08: PartyDaemon eboot base */
    uint64_t fn_on_csus_resp;       /* 0x10: pd_base + 0x216710 (13.20) / 0x216a80 (13.60) */
    uint64_t fn_str_assign_heap;    /* 0x18: pd_base + 0x2220 */
    uint64_t fn_get_cur_sec;        /* 0x20: pd_base + 0x20ea30 (13.20) / 0x20ebb0 (13.60) */
    uint64_t orig_get_user_ctx;     /* 0x28: trampoline to GetUserContext */

    /* Diagnostics / counters */
    uint64_t cnt_join_start;        /* 0x30 */
    uint64_t cnt_get_user_ctx;      /* 0x38 */
    uint64_t cnt_token_job;         /* 0x40 */
    uint32_t last_user_id;          /* 0x48 */
    uint32_t csus_by_ptr;           /* 0x4c: 0=13.20 (u8 val), 1=13.60 (ptr to {u8 csus, u8 age}) */

    /* Token config (NUL-terminated ASCII) */
    char token[256];                /* 0x50 */
    char token_type[32];            /* 0x150: "Bearer" or "" */
};

__attribute__((section(".ctx"), used))
volatile struct party_ctx g_ctx;

static inline uint64_t cstr_len(const volatile char *s) {
    uint64_t n = 0;
    while (s[n] != '\0') n++;
    return n;
}

/* Assign ASCII string to Sony libc++ std::string (24-byte SSO/heap layout:
 * +0x00 inline[16] or char*, +0x10 size, +0x18 cap where cap == 0xf is SSO).
 * Only calls sub_2220 when len >= 16 (sub_2220 always heap-allocates).
 */
static void assign_std_string(uint8_t *str_obj, const volatile char *src) {
    uint64_t len = cstr_len(src);
    if (len < 16) {
        for (uint64_t i = 0; i < len; i++) {
            str_obj[i] = (uint8_t)src[i];
        }
        str_obj[len] = 0;
        *(uint64_t *)(str_obj + 0x10) = len;
        *(uint64_t *)(str_obj + 0x18) = 0xf;
    } else {
        fn_str_assign_heap assign_heap = (fn_str_assign_heap)g_ctx.fn_str_assign_heap;
        assign_heap(str_obj, len, (const char *)src);
    }
}

/* Hook 1: JoinRequest::Start (13.20 0x2163b0)
 * Bypasses IsUserReady (0x21a020) and CSUS WebAPI check (0x216480 -> 0x2124c0)
 * by transitioning directly to state 2 and invoking OnValidateCommunicationRestrictionStatusResponse.
 */
__attribute__((used))
void hook_join_start(void *req) {
    g_ctx.cnt_join_start++;
    if (!req) return;
    uint8_t *p = (uint8_t *)req;
    if (*(uint32_t *)(p + 0x18) != 0) return;

    g_ctx.last_user_id = *(uint32_t *)(p + 0x30);
    /* State = 2 (CSUS pending), running = 1 */
    *(uint64_t *)(p + 0x18) = 0x200000001ULL;

    uint64_t req_id = *(uint64_t *)(p + 0x10);
    if (g_ctx.csus_by_ptr) {
        /* FW 13.60+: 4th arg (rcx) is a pointer to { uint8_t csus; uint8_t age_assurance; } */
        uint8_t unrestricted[8] = {0, 0, 0, 0, 0, 0, 0, 0};
        fn_on_csus_resp_ptr on_resp = (fn_on_csus_resp_ptr)g_ctx.fn_on_csus_resp;
        on_resp(req, req_id, 0, unrestricted);
    } else {
        fn_on_csus_resp on_resp = (fn_on_csus_resp)g_ctx.fn_on_csus_resp;
        on_resp(req, req_id, 0, 0);
    }
}

/* Hook 2: UserManager::GetUserContext (13.20 0x21a0b0)
 * Calls original; if user is not signed in to PSN (< 0), returns dummy non-zero u64
 * (which DiscordDaemonCore::Join 0x9290 ignores) and returns 0.
 */
__attribute__((used))
int32_t hook_get_user_ctx(void *core, uint32_t user_id, uint64_t *out) {
    g_ctx.cnt_get_user_ctx++;
    fn_get_user_ctx_orig orig = (fn_get_user_ctx_orig)g_ctx.orig_get_user_ctx;
    int32_t rc = orig(core, user_id, out);
    if (rc < 0 && out) {
        *out = 0x1337133713371337ULL;
        return 0;
    }
    return rc;
}

/* Hook 3: GetDiscordAccessTokenJob::Run (13.20 0x212bd0) — Option B (no PSN required)
 * Skips sceNpWebApi2CreateUserContext and Sony connectAccount REST call completely.
 */
__attribute__((used))
int32_t hook_token_job_run(void *job) {
    g_ctx.cnt_token_job++;
    if (!job) return -1;
    uint8_t *p = (uint8_t *)job;

    uint32_t user_id = *(uint32_t *)(p + 0x50);
    *(uint32_t *)(p + 0xe8) = user_id;
    g_ctx.last_user_id = user_id;

    /* TokenRecord at job + 0xf0 */
    assign_std_string(p + 0xf0,  g_ctx.token);
    assign_std_string(p + 0x110, g_ctx.token_type);

    fn_get_cur_sec get_sec = (fn_get_cur_sec)g_ctx.fn_get_cur_sec;
    *(uint64_t *)(p + 0x130) = get_sec();
    *(uint64_t *)(p + 0x138) = 0x7fffffffULL; /* far-future expiry so refresh timer doesn't fire */
    return 0;
}
