#ifndef STREAM_LOG_H
#define STREAM_LOG_H

#include <stdarg.h>
#include <stdio.h>
#include <time.h>

void stream_log_init(const char *path);
void stream_log_close(void);
void slog(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

/* Copy `in` to `out` with ids, tokens, addresses and user names masked.
 * slog() applies it to every line; call it directly for other sinks (klog). */
size_t log_redact(const char *in, char *out, size_t cap);

/* Mask this exact string wherever it appears in later log lines. */
void log_redact_secret(const char *s);

/* Show a PS5 system notification (not logged). */
void dng_notify(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

#endif
