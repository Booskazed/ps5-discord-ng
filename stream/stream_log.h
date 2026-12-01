#ifndef STREAM_LOG_H
#define STREAM_LOG_H

#include <stdarg.h>
#include <stdio.h>
#include <time.h>

void stream_log_init(const char *path);
void stream_log_close(void);
void slog(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

#endif
