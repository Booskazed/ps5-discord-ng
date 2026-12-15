#ifndef STREAM_HTTP_H
#define STREAM_HTTP_H

#include <stddef.h>
#include <stdint.h>

/* Run blocking HTTP control UI server on 0.0.0.0:port until stop_flag is set. */
int stream_http_run(uint16_t port, volatile int *stop_flag);

/* Sign-out handler for POST /api/logout. It writes a message for the page into
 * msg and returns 0 when the user is signed out. */
typedef int (*stream_http_logout_fn)(char *msg, size_t cap);
void stream_http_set_logout_handler(stream_http_logout_fn fn);

/* Reload SceShellUI handler for POST /api/reload_shellui. */
void stream_http_set_reload_ui_handler(stream_http_logout_fn fn);

#endif
