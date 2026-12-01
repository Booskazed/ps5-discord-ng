#include "stream_log.h"

#include <pthread.h>
#include <stdio.h>
#include <sys/stat.h>
#include <time.h>

static FILE *g_log_fp = NULL;
static pthread_mutex_t g_log_mtx = PTHREAD_MUTEX_INITIALIZER;

void stream_log_init(const char *path) {
    mkdir("/data/discord_ng", 0700);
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
