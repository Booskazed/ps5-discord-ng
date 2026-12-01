#ifndef STREAM_HTTP_H
#define STREAM_HTTP_H

#include <stdint.h>

/* Run blocking HTTP control UI server on 0.0.0.0:port until stop_flag is set. */
int stream_http_run(uint16_t port, volatile int *stop_flag);

#endif
