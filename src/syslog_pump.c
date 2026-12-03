/* Mirror ScePartyDaemon and SceDiscordDaemon in-memory logs into discord-ng.log.
 * See syslog_pump.h for the ring layouts (from static RE of NPXS40109 / NPXS40210
 * and libdiscord.sprx; same layout on every supported FW, offsets per fw_profile). */
#include "syslog_pump.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ps5/mdbg.h>

#include "stream_log.h"

#define PD_SLOTS        0x7fdu
#define PD_SLOT_SIZE    0x100u
#define PD_BATCH        64u     /* slots per read */
#define PD_BACKLOG      128u    /* slots replayed on first attach */

#define DD_CHUNK        0x10000u
#define DD_BACKLOG      0x4000u /* bytes replayed on first attach */
#define DD_MAX_CAP      0x1000000u

static int rd(pid_t pid, uintptr_t addr, void *out, size_t len) {
    return mdbg_copyout(pid, (intptr_t)addr, out, len);
}

/* Emit each line of msg with a tag, skipping empty lines. */
static void emit_lines(const char *tag, char *msg) {
    char *save = NULL;
    for (char *ln = strtok_r(msg, "\r\n", &save); ln; ln = strtok_r(NULL, "\r\n", &save))
        if (*ln) slog("%s %.1000s\n", tag, ln);   /* keep "\n" inside slog's 1024-byte buffer */
}

/* ---- ScePartyDaemon ------------------------------------------------------ */

static struct {
    pid_t pid;
    uint64_t ring;
    uint32_t next;
    int init;
} g_pd;

void syslog_pump_party(pid_t pid, uintptr_t ring_global) {
    uint64_t ring = 0;
    if (pid <= 0 || rd(pid, ring_global, &ring, sizeof(ring)) != 0 || !ring) return;

    if (pid != g_pd.pid || ring != g_pd.ring) {
        g_pd.pid = pid;
        g_pd.ring = ring;
        g_pd.init = 0;
    }
    uint32_t ctr = 0;
    if (rd(pid, ring, &ctr, sizeof(ctr)) != 0) return;

    if (!g_pd.init) {
        g_pd.next = ctr > PD_BACKLOG ? ctr - PD_BACKLOG : 0;
        g_pd.init = 1;
        slog("[pd] log ring @%#lx counter=%u\n", (unsigned long)ring, ctr);
    }
    if ((int32_t)(ctr - g_pd.next) < 0) g_pd.next = ctr;           /* ring reset */
    if (ctr - g_pd.next > PD_SLOTS) {                               /* overrun */
        slog("[pd] (%u lines lost)\n", ctr - g_pd.next - PD_SLOTS);
        g_pd.next = ctr - PD_SLOTS;
    }

    static char buf[PD_BATCH * PD_SLOT_SIZE];
    while (g_pd.next != ctr) {
        uint32_t idx = g_pd.next % PD_SLOTS;
        uint32_t n = ctr - g_pd.next;
        if (n > PD_SLOTS - idx) n = PD_SLOTS - idx;
        if (n > PD_BATCH) n = PD_BATCH;
        if (rd(pid, ring + 4 + (uintptr_t)idx * PD_SLOT_SIZE, buf, (size_t)n * PD_SLOT_SIZE) != 0)
            return;
        for (uint32_t k = 0; k < n; k++) {
            char *slot = buf + (size_t)k * PD_SLOT_SIZE;
            slot[PD_SLOT_SIZE - 1] = '\0';
            /* Slot is "%08u: msg"; skip slots overwritten since we read the counter. */
            char *end = NULL;
            unsigned long seq = strtoul(slot, &end, 10);
            if (!end || end[0] != ':' || (uint32_t)seq != g_pd.next + k) continue;
            char *msg = end + 1;
            if (*msg == ' ') msg++;
            emit_lines("[pd]", msg);
        }
        g_pd.next += n;
    }
}

/* ---- SceDiscordDaemon (libdiscord log sink) ------------------------------ */

struct dd_ring_hdr {
    uint64_t f00, f08;
    uint64_t buf;      /* +0x10 */
    uint64_t cap;      /* +0x18 */
    uint64_t wp;       /* +0x20 */
    uint8_t  wrapped;  /* +0x28 */
};

static struct {
    pid_t pid;
    uint64_t obj;
    uint64_t wp;
    int init;
    char *chunk;
    char pend[0x400 + 1];   /* message split across reads */
    size_t pend_len;
    int skip_first;         /* drop the next (partial) message */
} g_dd;

/* Feed raw ring bytes; entries are NUL-terminated. */
static void dd_feed(const char *p, size_t len) {
    for (size_t i = 0; i < len; i++) {
        char c = p[i];
        if (c == '\0') {
            g_dd.pend[g_dd.pend_len] = '\0';
            if (g_dd.pend_len && !g_dd.skip_first) emit_lines("[dd]", g_dd.pend);
            g_dd.skip_first = 0;
            g_dd.pend_len = 0;
        } else if (g_dd.pend_len < sizeof(g_dd.pend) - 1) {
            g_dd.pend[g_dd.pend_len++] = c;
        }
    }
}

static int dd_copy(pid_t pid, uint64_t buf, uint64_t from, uint64_t to) {
    while (from < to) {
        size_t n = (size_t)(to - from);
        if (n > DD_CHUNK) n = DD_CHUNK;
        if (rd(pid, buf + from, g_dd.chunk, n) != 0) return -1;
        dd_feed(g_dd.chunk, n);
        from += n;
    }
    return 0;
}

void syslog_pump_daemon(pid_t pid, uintptr_t sink_global) {
    uint64_t obj = 0;
    if (pid <= 0 || rd(pid, sink_global, &obj, sizeof(obj)) != 0 || !obj) return;

    struct dd_ring_hdr h;
    if (rd(pid, obj, &h, sizeof(h)) != 0) return;
    if (!h.buf || h.cap < 0x1000 || h.cap > DD_MAX_CAP || h.wp > h.cap || h.wrapped > 1) return;

    if (!g_dd.chunk && !(g_dd.chunk = malloc(DD_CHUNK))) return;

    if (pid != g_dd.pid || obj != g_dd.obj || !g_dd.init) {
        g_dd.pid = pid;
        g_dd.obj = obj;
        g_dd.init = 1;
        g_dd.pend_len = 0;
        slog("[dd] log ring @%#lx cap=%#lx wp=%#lx wrapped=%u\n",
             (unsigned long)obj, (unsigned long)h.cap, (unsigned long)h.wp, h.wrapped);
        /* Replay the tail of what is already there, starting at a message boundary. */
        uint64_t start = h.wp > DD_BACKLOG ? h.wp - DD_BACKLOG : 0;
        g_dd.skip_first = (start > 0);  /* first message is cut mid-way */
        dd_copy(pid, h.buf, start, h.wp);
        g_dd.wp = h.wp;
        return;
    }

    if (h.wp == g_dd.wp) return;
    if (h.wp > g_dd.wp) {
        dd_copy(pid, h.buf, g_dd.wp, h.wp);
    } else {                         /* writer wrapped since last poll */
        dd_copy(pid, h.buf, g_dd.wp, h.cap);
        dd_copy(pid, h.buf, 0, h.wp);
    }
    g_dd.wp = h.wp;
}
