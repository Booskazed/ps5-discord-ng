#include "discord_ident.h"
#include "stream_log.h"
#include "stream_ws.h"

#include <openssl/rand.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Chrome stable major version on Windows. Bump with each release; real users
 * often trail by a version or two, so a slightly old value is normal. */
#define CHROME_MAJOR "159"

/* Used when discord.com/login can't be read. Bump with each release. */
#define FALLBACK_BUILD_NUMBER 685495

#define LOCALE "en-US"

static pthread_once_t g_once = PTHREAD_ONCE_INIT;
static char g_ua[160];
static char g_web_props[1024];
static char g_rest[2048];

static void uuid4(char out[37]) {
    uint8_t b[16];
    RAND_bytes(b, sizeof(b));
    b[6] = (uint8_t)((b[6] & 0x0f) | 0x40);
    b[8] = (uint8_t)((b[8] & 0x3f) | 0x80);
    snprintf(out, 37, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
             b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
}

static void base64(const char *in, char *out, size_t cap) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t n = strlen(in), j = 0;
    for (size_t i = 0; i < n && j + 4 < cap; i += 3) {
        uint32_t v = (uint32_t)(uint8_t)in[i] << 16;
        if (i + 1 < n) v |= (uint32_t)(uint8_t)in[i + 1] << 8;
        if (i + 2 < n) v |= (uint32_t)(uint8_t)in[i + 2];
        out[j++] = tbl[(v >> 18) & 0x3f];
        out[j++] = tbl[(v >> 12) & 0x3f];
        out[j++] = i + 1 < n ? tbl[(v >> 6) & 0x3f] : '=';
        out[j++] = i + 2 < n ? tbl[v & 0x3f] : '=';
    }
    out[j] = '\0';
}

/* The web app embeds its build in GLOBAL_ENV: ..."BUILD_NUMBER":"685495"... */
static long fetch_build_number(void) {
    char *body = NULL;
    int st = stream_https_request("discord.com", "GET", "/login",
        "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n"
        "Accept-Language: " LOCALE ",en;q=0.9\r\n",
        NULL, &body, 512 * 1024);
    long build = 0;
    if (st == 200 && body) {
        const char *p = strstr(body, "\"BUILD_NUMBER\":\"");
        if (p) build = strtol(p + 16, NULL, 10);
    }
    free(body);
    if (build < 100000 || build > 99999999) {
        slog("[ident] could not read the Discord web build (HTTP %d), using %d\n", st, FALLBACK_BUILD_NUMBER);
        return FALLBACK_BUILD_NUMBER;
    }
    return build;
}

/* Field order follows the web client's super properties builder. */
static void super_props(char *out, size_t cap, long build, const char *launch_id, const char *extra) {
    snprintf(out, cap,
        "{\"os\":\"Windows\",\"browser\":\"Chrome\",\"device\":\"\",\"device_model_name\":\"\","
        "\"system_locale\":\"" LOCALE "\",\"has_client_mods\":false,"
        "\"browser_user_agent\":\"%s\",\"browser_version\":\"" CHROME_MAJOR ".0.0.0\","
        "\"os_version\":\"10\",\"referrer\":\"\",\"referring_domain\":\"\","
        "\"referrer_current\":\"\",\"referring_domain_current\":\"\","
        "\"release_channel\":\"stable\",\"client_build_number\":%ld,"
        "\"client_event_source\":null,\"client_launch_id\":\"%s\"%s}",
        g_ua, build, launch_id, extra);
}

static void init_once(void) {
    dng_ident_user_agent(); /* the build fetch below sends it */
    long build = fetch_build_number();
    char launch_id[37], heartbeat_id[37];
    uuid4(launch_id);
    uuid4(heartbeat_id);

    char extra[128], b64[1400];
    snprintf(extra, sizeof(extra),
             ",\"client_heartbeat_session_id\":\"%s\",\"client_app_state\":\"focused\"", heartbeat_id);
    super_props(g_web_props, sizeof(g_web_props), build, launch_id, extra);
    base64(g_web_props, b64, sizeof(b64));
    snprintf(g_rest, sizeof(g_rest),
             "Accept: */*\r\n"
             "Accept-Language: " LOCALE ",en;q=0.9\r\n"
             "X-Debug-Options: bugReporterEnabled\r\n"
             "X-Discord-Locale: " LOCALE "\r\n"
             "X-Super-Properties: %s\r\n",
             b64);

    slog("[ident] web client identity: build %ld, Chrome %s\n", build, CHROME_MAJOR);
}

void dng_ident_init(void) { pthread_once(&g_once, init_once); }

const char *dng_ident_user_agent(void) {
    /* Needed during init itself (the build fetch), so don't recurse into it. */
    if (!g_ua[0])
        snprintf(g_ua, sizeof(g_ua),
                 "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                 "(KHTML, like Gecko) Chrome/" CHROME_MAJOR ".0.0.0 Safari/537.36");
    return g_ua;
}


const char *dng_ident_rest_headers(void) { dng_ident_init(); return g_rest; }

const char *dng_ident_web_properties(void) { dng_ident_init(); return g_web_props; }

/* SceDiscordDaemon (Discord Social SDK 1.8.21747, FW 12.x/13.x) REST identity:
 * its HTTP template User-Agent and the super properties it sends, keys sorted
 * as its JSON writer emits them. */
#define CONSOLE_UA "Discord/1.0 SceHttp2/5.000"
#define CONSOLE_PROPS                                                                     \
    "{\"browser\":\"Discord Embedded\",\"browser_user_agent\":\"Discord Embedded/1.8.21747\"," \
    "\"browser_version\":\"1.8.21747\",\"client_build_number\":21747,"                    \
    "\"client_version\":\"1.8.21747\",\"design_id\":0,\"native_build_number\":21747,"     \
    "\"os\":\"Playstation\",\"release_channel\":\"unknown\"}"

static pthread_once_t g_console_once = PTHREAD_ONCE_INIT;
static char g_console[512];

static void console_init_once(void) {
    char b64[400];
    base64(CONSOLE_PROPS, b64, sizeof(b64));
    snprintf(g_console, sizeof(g_console),
             "User-Agent: " CONSOLE_UA "\r\nX-Super-Properties: %s\r\n", b64);
}

const char *dng_ident_console_user_agent(void) {
    return CONSOLE_UA;
}

const char *dng_ident_console_rest_headers(void) {
    pthread_once(&g_console_once, console_init_once);
    return g_console;
}
