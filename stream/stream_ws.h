#ifndef STREAM_WS_H
#define STREAM_WS_H

#include <stddef.h>
#include <stdint.h>

typedef struct stream_ws stream_ws_t;

#define WS_OP_CONT   0x0
#define WS_OP_TEXT   0x1
#define WS_OP_BINARY 0x2
#define WS_OP_CLOSE  0x8
#define WS_OP_PING   0x9
#define WS_OP_PONG   0xA

/* Connect to wss://host:port/path. Returns NULL on error. */
stream_ws_t *stream_ws_connect(const char *host, uint16_t port, const char *path);

/* Close and free WebSocket + TLS + TCP socket. */
void stream_ws_close(stream_ws_t *ws);

/* Send a masked text frame (opcode 0x1). Thread-safe via internal write mutex. */
int stream_ws_send_text(stream_ws_t *ws, const char *text, size_t len);

/* Send a masked binary frame (opcode 0x2). Thread-safe via internal write mutex. */
int stream_ws_send_binary(stream_ws_t *ws, const uint8_t *data, size_t len);

/* Poll and receive one complete message (handles fragmentation and auto-pongs pings).
 * Returns:
 *   >0 : message received (sets *out_op to WS_OP_TEXT or WS_OP_BINARY,
 *        *out_buf is malloc'd & NUL-terminated for text, caller must free())
 *    0 : timeout (no complete message yet)
 *   -1 : closed or fatal error (if close frame had a code, stored in *out_close_code)
 */
int stream_ws_recv(stream_ws_t *ws, int timeout_ms,
                   uint8_t *out_op, uint8_t **out_buf, size_t *out_len,
                   uint16_t *out_close_code);

/* One-shot HTTPS request (Connection: close). `headers` holds extra
 * "Name: value\r\n" lines. On success *out_body is a malloc'd, NUL-terminated
 * body (caller frees) of at most max_body bytes. Returns the HTTP status, or -1. */
int stream_https_request(const char *host, const char *method, const char *path,
                         const char *headers, const char *body,
                         char **out_body, size_t max_body);

/* Current real UTC epoch milliseconds, synced from Discord's HTTP 101 Date header. */
int64_t stream_ws_utc_now_ms(void);

#endif
