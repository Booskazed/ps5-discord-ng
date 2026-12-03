#include "stream_log.h"

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

static FILE *g_log_fp = NULL;
static pthread_mutex_t g_log_mtx = PTHREAD_MUTEX_INITIALIZER;

/* ---- Redaction -------------------------------------------------------------
 * Every line (ours, ScePartyDaemon's and SceDiscordDaemon's) passes through
 * log_redact() before it reaches the file, stdout or klog, so discord-ng.log can
 * be posted publicly as-is. Masked:
 *   - Discord tokens (three dot-separated base64url segments)
 *   - Discord snowflakes (17-20 digit runs: user/guild/channel/message ids,
 *     PSN account ids); 16-digit libdiscord microsecond timestamps are kept
 *   - hex runs >= 24 chars (session ids, peer ids, MLS key packages)
 *   - public IPv4 addresses, IPv6/MAC addresses, e-mail addresses
 *   - the value after identifying keys (userId=, user=, PS5:, sid=, "token":, ...)
 * Values masked through a key are remembered (with decimal/hex variants of
 * numbers), so later bare occurrences of the same value are masked too. */

#define RD_SECRETS    48
#define RD_SECRET_LEN 128

static pthread_mutex_t g_rd_mtx = PTHREAD_MUTEX_INITIALIZER;
static char g_secret[RD_SECRETS][RD_SECRET_LEN];
static size_t g_secret_len[RD_SECRETS];
static unsigned g_secret_n, g_secret_next;

enum { V_NUM, V_WORD };
#define K_NOSPACE 1u   /* no space allowed between separator and value */

struct rd_key {
    const char *key;
    const char *seps;   /* accepted separators; " " = key followed by one space */
    uint8_t cls;
    uint8_t min;        /* minimum value length */
    uint8_t flags;
};

static const struct rd_key KEYS[] = {
    { "userId",        "=:",  V_NUM,  1, 0 },
    { "user_id",       "=:",  V_NUM,  1, 0 },
    { "contextUserId", "=:",  V_NUM,  1, 0 },
    { "discordUserId", "=:",  V_NUM,  1, 0 },
    { "accountId",     "=:",  V_NUM,  1, 0 },
    { "PS5",           ":",   V_NUM,  1, 0 },
    { "user",          "[(",  V_NUM,  1, 0 },
    { "user",          "=:",  V_WORD, 1, K_NOSPACE },
    { "username",      "=:",  V_WORD, 1, 0 },
    { "global_name",   "=:",  V_WORD, 1, 0 },
    { "display_name",  "=:",  V_WORD, 1, 0 },
    { "nick",          "=:",  V_WORD, 1, K_NOSPACE },
    { "onlineId",      "=:",  V_WORD, 1, 0 },
    { "email",         "=:",  V_WORD, 1, 0 },
    { "phone",         "=:",  V_WORD, 1, K_NOSPACE },
    { "password",      "=:",  V_WORD, 1, 0 },
    { "sid",           "=:",  V_WORD, 4, 0 },
    { "vsid",          "=:",  V_WORD, 4, 0 },
    { "session_id",    "=:",  V_WORD, 4, 0 },
    { "sessionId",     "=:",  V_WORD, 4, 0 },
    { "peerId",        "=:",  V_WORD, 4, 0 },
    { "token",         "=:",  V_WORD, 4, K_NOSPACE },
    { "ticket",        "=:",  V_WORD, 4, K_NOSPACE },
    { "fingerprint",   "=:",  V_WORD, 4, K_NOSPACE },
    { "authorization", "=:",  V_WORD, 8, 0 },
    { "bearer",        " ",   V_WORD, 8, 0 },
};

static int is_alnum(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}
static int is_digit(char c) { return c >= '0' && c <= '9'; }
static int is_hex(char c) {
    return is_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}
static int is_b64u(char c) { return is_alnum(c) || c == '_' || c == '-'; }
static int is_word(char c) { return is_alnum(c) || c == '_' || c == '.' || c == '-'; }
static char lower(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }

struct rd_out { char *p; size_t cap, n; };

static void out_put(struct rd_out *o, const char *s, size_t len) {
    while (len-- && o->n + 1 < o->cap) o->p[o->n++] = *s++;
}
static void out_str(struct rd_out *o, const char *s) { out_put(o, s, strlen(s)); }

static void secret_add_locked(const char *s, size_t len) {
    if (len < 4 || len >= RD_SECRET_LEN) return;
    for (unsigned i = 0; i < g_secret_n; i++)
        if (g_secret_len[i] == len && !memcmp(g_secret[i], s, len)) return;
    unsigned slot = g_secret_next;
    g_secret_next = (g_secret_next + 1) % RD_SECRETS;
    if (g_secret_n < RD_SECRETS) g_secret_n++;
    memcpy(g_secret[slot], s, len);
    g_secret[slot][len] = '\0';
    g_secret_len[slot] = len;
}

/* Remember a number in every spelling the system logs use. */
static void secret_add_num_locked(unsigned long long v) {
    char b[32];
    int n;
    if (v < 0x1000) return;
    n = snprintf(b, sizeof(b), "%llu", v);   secret_add_locked(b, (size_t)n);
    n = snprintf(b, sizeof(b), "%llx", v);   secret_add_locked(b, (size_t)n);
    n = snprintf(b, sizeof(b), "%llX", v);   secret_add_locked(b, (size_t)n);
    n = snprintf(b, sizeof(b), "0x%llx", v); secret_add_locked(b, (size_t)n);
}

void log_redact_secret(const char *s) {
    if (!s) return;
    pthread_mutex_lock(&g_rd_mtx);
    secret_add_locked(s, strlen(s));
    pthread_mutex_unlock(&g_rd_mtx);
}

/* Discord token: >=20 . >=4 . >=20 base64url chars. Returns length or 0. */
static size_t m_token(const char *s) {
    size_t i = 0, a, b, c;
    for (a = 0; is_b64u(s[i]); i++, a++) {}
    if (a < 20 || s[i] != '.') return 0;
    for (i++, b = 0; is_b64u(s[i]); i++, b++) {}
    if (b < 4 || s[i] != '.') return 0;
    for (i++, c = 0; is_b64u(s[i]); i++, c++) {}
    return c >= 20 ? i : 0;
}

static size_t m_email(const char *s) {
    size_t i = 0, dots = 0;
    while (is_alnum(s[i]) || s[i] == '.' || s[i] == '_' || s[i] == '%' || s[i] == '+' || s[i] == '-') i++;
    if (i == 0 || s[i] != '@' || !is_alnum(s[i + 1])) return 0;
    for (i++; is_alnum(s[i]) || s[i] == '-' || (s[i] == '.' && is_alnum(s[i + 1])); i++)
        if (s[i] == '.') dots++;
    return dots ? i : 0;
}

static int ipv4_private(const int o[4]) {
    if (o[0] == 0 || o[0] == 10 || o[0] == 127) return 1;
    if (o[0] == 172 && o[1] >= 16 && o[1] <= 31) return 1;
    if (o[0] == 192 && o[1] == 168) return 1;
    if (o[0] == 169 && o[1] == 254) return 1;
    if (o[0] >= 224) return 1;   /* multicast, broadcast */
    return 0;
}

/* Public IPv4 address. Returns length, 0 if none or not public. */
static size_t m_ipv4(const char *s) {
    int o[4];
    size_t i = 0;
    for (int k = 0; k < 4; k++) {
        size_t d = 0;
        int v = 0;
        while (is_digit(s[i]) && d < 4) { v = v * 10 + (s[i] - '0'); i++; d++; }
        if (d == 0 || d > 3 || v > 255) return 0;
        o[k] = v;
        if (k < 3) {
            if (s[i] != '.') return 0;
            i++;
        }
    }
    if (is_alnum(s[i]) || (s[i] == '.' && is_digit(s[i + 1]))) return 0;
    return ipv4_private(o) ? 0 : i;
}

/* IPv6 or MAC address: hex groups of <= 4, at least one digit, and either
 * "::" or >= 5 colons. Returns length or 0. */
static size_t m_colon_addr(const char *s) {
    size_t i = 0, colons = 0, grp = 0;
    int dbl = 0, digit = 0;
    for (;; i++) {
        char c = s[i];
        if (c == ':') {
            if (i && s[i - 1] == ':') dbl = 1;
            colons++;
            grp = 0;
        } else if (is_hex(c)) {
            if (++grp > 4) return 0;
            if (is_digit(c)) digit = 1;
        } else {
            break;
        }
    }
    if (is_alnum(s[i]) || s[i] == '_' || s[i] == '.') return 0;
    if (s[i - 1] == ':' && !dbl) return 0;
    return (digit && colons >= 2 && (dbl || colons >= 5)) ? i : 0;
}

/* Learned secret at s. Returns length or 0. Caller holds g_rd_mtx. */
static size_t m_secret(const char *s) {
    for (unsigned k = 0; k < g_secret_n; k++) {
        size_t len = g_secret_len[k];
        if (!strncmp(s, g_secret[k], len) && !is_alnum(s[len])) return len;
    }
    return 0;
}

/* key<sep>value: masks the value. Returns input consumed, 0 if no match. */
static size_t m_key(const char *s, struct rd_out *o) {
    for (size_t k = 0; k < sizeof(KEYS) / sizeof(KEYS[0]); k++) {
        const struct rd_key *e = &KEYS[k];
        size_t kl = strlen(e->key), i, v0, vl;
        for (i = 0; i < kl; i++)
            if (lower(s[i]) != lower(e->key[i])) break;
        if (i < kl || is_alnum(s[kl]) || s[kl] == '_') continue;

        i = kl;
        if (s[i] == '"') i++;
        if (e->seps[0] == ' ') {
            if (s[i] != ' ') continue;
            i++;
        } else {
            size_t sp = 0;
            while (s[i] == ' ' && sp < 2) { i++; sp++; }
            if (!s[i] || !strchr(e->seps, s[i])) continue;
            if (sp && (s[i] == '[' || s[i] == '(')) continue;
            i++;
            sp = 0;
            while (s[i] == ' ' && sp < 2) { i++; sp++; }
            if (sp && (e->flags & K_NOSPACE)) continue;
        }
        if (s[i] == '\'' || s[i] == '"') i++;

        v0 = i;
        if (e->cls == V_NUM) {
            if (s[i] == '0' && (s[i + 1] == 'x' || s[i + 1] == 'X') && is_hex(s[i + 2])) {
                for (i += 2; is_hex(s[i]); i++) {}
            } else {
                while (is_digit(s[i])) i++;
            }
            if (is_alnum(s[i])) continue;
        } else {
            while (is_word(s[i])) i++;
            while (i > v0 && s[i - 1] == '.') i--;   /* sentence period */
        }
        vl = i - v0;
        if (vl < e->min || vl == 0) continue;

        int zero = 1;
        for (size_t z = v0; z < i; z++)
            if (s[z] != '0' && s[z] != 'x' && s[z] != 'X') { zero = 0; break; }
        if (zero) continue;

        size_t nd = 0;
        while (nd < vl && is_digit(s[v0 + nd])) nd++;
        if (e->cls == V_NUM || nd == vl) {
            secret_add_num_locked(strtoull(s + v0, NULL, 0));
        } else if (vl >= 5) {
            secret_add_locked(s + v0, vl);
        }
        out_put(o, s, v0);
        out_str(o, "<redacted>");
        return i;
    }
    return 0;
}

size_t log_redact(const char *in, char *out, size_t cap) {
    struct rd_out o = { out, cap, 0 };
    size_t i = 0;
    if (!cap) return 0;

    pthread_mutex_lock(&g_rd_mtx);
    while (in[i]) {
        char c = in[i];
        if (!is_alnum(c) || (i && is_alnum(in[i - 1]))) {
            out_put(&o, &in[i], 1);
            i++;
            continue;
        }
        const char *s = in + i;
        size_t n;
        if ((n = m_token(s)))      { out_str(&o, "<token>"); i += n; continue; }
        if ((n = m_email(s)))      { out_str(&o, "<email>"); i += n; continue; }
        if ((n = m_ipv4(s)))       { out_str(&o, "<ip>");    i += n; continue; }
        if ((n = m_colon_addr(s))) { out_str(&o, "<addr>");  i += n; continue; }
        if ((n = m_key(s, &o)))    { i += n; continue; }

        size_t run = 0, digits = 0, hex = 0;
        while (is_alnum(s[run])) {
            if (is_digit(s[run])) digits++;
            if (is_hex(s[run])) hex++;
            run++;
        }
        if (digits == run && run >= 17 && run <= 20) { out_str(&o, "<id>");  i += run; continue; }
        if (hex == run && run >= 24 && digits)       { out_str(&o, "<hex>"); i += run; continue; }
        if ((n = m_secret(s)))                       { out_str(&o, "<redacted>"); i += n; continue; }
        out_put(&o, s, run);
        i += run;
    }
    pthread_mutex_unlock(&g_rd_mtx);
    out[o.n] = '\0';
    return o.n;
}

/* ---- Log file --------------------------------------------------------------- */

void stream_log_init(const char *path) {
    mkdir("/data/discord-ng", 0700);
    pthread_mutex_lock(&g_log_mtx);
    if (g_log_fp) fclose(g_log_fp);
    g_log_fp = fopen(path, "wb");
    pthread_mutex_unlock(&g_log_mtx);
}

void stream_log_close(void) {
    pthread_mutex_lock(&g_log_mtx);
    if (g_log_fp) { fclose(g_log_fp); g_log_fp = NULL; }
    pthread_mutex_unlock(&g_log_mtx);
}

void slog(const char *fmt, ...) {
    char raw[1024], msg[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(raw, sizeof(raw), fmt, ap);
    va_end(ap);
    log_redact(raw, msg, sizeof(msg));

    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    char line[1100];
    snprintf(line, sizeof(line), "[%5ld.%03ld] %s",
             (long)ts.tv_sec, (long)(ts.tv_nsec / 1000000L), msg);

    pthread_mutex_lock(&g_log_mtx);
    fputs(line, stdout);
    fflush(stdout);
    if (g_log_fp) {
        fputs(line, g_log_fp);
        fflush(g_log_fp);
    }
    pthread_mutex_unlock(&g_log_mtx);
}

typedef struct dng_notify_req { char u[45]; char message[3075]; } dng_notify_req_t;
extern int sceKernelSendNotificationRequest(int, dng_notify_req_t *, size_t, int);

void dng_notify(const char *fmt, ...) {
    dng_notify_req_t req;
    memset(&req, 0, sizeof(req));
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(req.message, sizeof(req.message), fmt, ap);
    va_end(ap);
    sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
}
