#include "stream_avcap.h"
#include "stream_gw.h"
#include "stream_http.h"
#include "stream_log.h"

#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define STREAM_DIR      "/data/discord_ng"
#define STREAM_LOG_PATH "/data/discord_ng/stream.log"
#define STREAM_PID_PATH "/data/discord_ng/stream_pid"
#define STREAM_HTTP_PORT 8098

static FILE *g_log_fp = NULL;
static pthread_mutex_t g_log_mtx = PTHREAD_MUTEX_INITIALIZER;
static volatile int g_stop = 0;

void stream_log_init(const char *path) {
    mkdir(STREAM_DIR, 0700);
    g_log_fp = fopen(path, "wb");
}

void stream_log_close(void) {
    if (g_log_fp) { fclose(g_log_fp); g_log_fp = NULL; }
}

void slog(const char *fmt, ...) {
    char msg[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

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

static void on_sig(int sig) {
    (void)sig;
    g_stop = 1;
}

static void kill_previous_instance(void) {
    FILE *f = fopen(STREAM_PID_PATH, "rb");
    if (f) {
        int old_pid = 0;
        if (fscanf(f, "%d", &old_pid) == 1 && old_pid > 1 && old_pid != (int)getpid()) {
            kill(old_pid, SIGTERM);
            usleep(300000);
        }
        fclose(f);
    }
    f = fopen(STREAM_PID_PATH, "wb");
    if (f) {
        fprintf(f, "%d\n", (int)getpid());
        fclose(f);
    }
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, on_sig);
    signal(SIGINT, on_sig);

    kill_previous_instance();
    stream_log_init(STREAM_LOG_PATH);
    slog("=== ps5-discord-stream starting (pid=%d, ui=:%d) ===\n",
         (int)getpid(), STREAM_HTTP_PORT);

    if (stream_avcap_global_init() != 0) {
        slog("WARNING: libSceAvcap2 preload failed; Go Live will fail until resolved\n");
    }

    stream_gw_start();
    stream_http_run(STREAM_HTTP_PORT, &g_stop);

    slog("=== ps5-discord-stream shutting down ===\n");
    stream_gw_stop_all();
    stream_log_close();
    return 0;
}
