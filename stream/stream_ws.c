#include "stream_ws.h"
#include "stream_log.h"
#include "discord_ident.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int64_t g_utc_offset_sec = 0;

static int64_t days_from_civil(int y, unsigned m, unsigned d) {
    y -= (m <= 2);
    int era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return (int64_t)era * 146097 + (int64_t)doe - 719468;
}

static void sync_utc_from_http_date(const char *hdr) {
    static const char *MONS[12] = {
        "Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"
    };
    const char *p = hdr;
    while ((p = strstr(p, "\r\n")) != NULL) {
        p += 2;
        if (strncasecmp(p, "Date:", 5) == 0) {
            p += 5;
            while (*p == ' ' || *p == '\t') p++;
            const char *comma = strchr(p, ',');
            if (comma) p = comma + 1;
            int day = 0, year = 0, hh = 0, mm = 0, ss = 0;
            char mon[8] = {0};
            if (sscanf(p, " %d %3s %d %d:%d:%d", &day, mon, &year, &hh, &mm, &ss) == 6) {
                unsigned m = 0;
                for (unsigned i = 0; i < 12; i++) {
                    if (strncasecmp(mon, MONS[i], 3) == 0) { m = i + 1; break; }
                }
                if (m >= 1 && m <= 12 && year >= 2020) {
                    int64_t srv = days_from_civil(year, m, (unsigned)day) * 86400LL
                                + (int64_t)hh * 3600LL + (int64_t)mm * 60LL + (int64_t)ss;
                    int64_t loc = (int64_t)time(NULL);
                    g_utc_offset_sec = srv - loc;
                    if (g_utc_offset_sec > 5 || g_utc_offset_sec < -5) {
                        slog("[ws] synced UTC clock from Discord Date header (offset=%+lld s)\n",
                             (long long)g_utc_offset_sec);
                    }
                }
            }
            return;
        }
    }
}

int64_t stream_ws_utc_now_ms(void) {
    return ((int64_t)time(NULL) + g_utc_offset_sec) * 1000LL;
}

struct stream_ws {
    int fd;
    SSL_CTX *ctx;
    SSL *ssl;
    pthread_mutex_t wr_mtx;
    int closed;
};

static int ssl_write_all(SSL *ssl, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int n = SSL_write(ssl, buf + sent, (int)(len - sent));
        if (n <= 0) {
            int err = SSL_get_error(ssl, n);
            if (err == SSL_ERROR_WANT_WRITE || err == SSL_ERROR_WANT_READ) {
                usleep(1000);
                continue;
            }
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

static int ssl_read_exact(SSL *ssl, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        int n = SSL_read(ssl, buf + got, (int)(len - got));
        if (n <= 0) {
            int err = SSL_get_error(ssl, n);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                usleep(1000);
                continue;
            }
            return -1;
        }
        got += (size_t)n;
    }
    return 0;
}

static void b64_encode_16(const uint8_t in[16], char out[25]) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t j = 0;
    for (size_t i = 0; i < 16; i += 3) {
        uint32_t v = ((uint32_t)in[i] << 16) |
                     ((i + 1 < 16 ? (uint32_t)in[i + 1] : 0) << 8) |
                     (i + 2 < 16 ? (uint32_t)in[i + 2] : 0);
        out[j++] = tbl[(v >> 18) & 0x3f];
        out[j++] = tbl[(v >> 12) & 0x3f];
        out[j++] = (i + 1 < 16) ? tbl[(v >> 6) & 0x3f] : '=';
        out[j++] = (i + 2 < 16) ? tbl[v & 0x3f] : '=';
    }
    out[j] = '\0';
}

/* TCP connect + TLS handshake to host:port. Logs failures with `tag`. */
static int tls_open(const char *tag, const char *host, uint16_t port,
                    int *out_fd, SSL_CTX **out_ctx, SSL **out_ssl) {
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);
    int gai = getaddrinfo(host, port_str, &hints, &res);
    if (gai != 0 || !res) {
        slog("[%s] getaddrinfo(%s:%u) failed: %d\n", tag, host, (unsigned)port, gai);
        return -1;
    }

    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) {
        freeaddrinfo(res);
        return -1;
    }

    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    struct timeval tv = { .tv_sec = 10, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
        slog("[%s] connect(%s:%u) failed: errno=%d\n", tag, host, (unsigned)port, errno);
        close(fd);
        freeaddrinfo(res);
        return -1;
    }
    freeaddrinfo(res);

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) { close(fd); return -1; }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);

    SSL *ssl = SSL_new(ctx);
    if (!ssl) { SSL_CTX_free(ctx); close(fd); return -1; }
    SSL_set_tlsext_host_name(ssl, host);
    SSL_set_fd(ssl, fd);

    if (SSL_connect(ssl) != 1) {
        slog("[%s] SSL_connect(%s) failed\n", tag, host);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        close(fd);
        return -1;
    }
    *out_fd = fd;
    *out_ctx = ctx;
    *out_ssl = ssl;
    return 0;
}

stream_ws_t *stream_ws_connect(const char *host, uint16_t port, const char *path) {
    int fd;
    SSL_CTX *ctx;
    SSL *ssl;
    if (tls_open("ws", host, port, &fd, &ctx, &ssl) != 0) return NULL;

    uint8_t nonce[16];
    RAND_bytes(nonce, sizeof(nonce));
    char key_b64[25];
    b64_encode_16(nonce, key_b64);

    char req[1024];
    int rlen = snprintf(req, sizeof(req),
        "GET %s HTTP/1.1\r\n"
        "Host: %s\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Origin: https://discord.com\r\n"
        "Sec-WebSocket-Key: %s\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "User-Agent: %s\r\n"
        "\r\n",
        path && path[0] ? path : "/", host, key_b64, dng_ident_user_agent());

    if (ssl_write_all(ssl, (const uint8_t *)req, (size_t)rlen) != 0) {
        SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
        return NULL;
    }

    /* Read HTTP upgrade response headers byte-by-byte until \r\n\r\n */
    char hdr[2048];
    size_t hlen = 0;
    while (hlen + 1 < sizeof(hdr)) {
        uint8_t ch = 0;
        if (ssl_read_exact(ssl, &ch, 1) != 0) {
            slog("[ws] EOF during HTTP upgrade on %s\n", host);
            SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
            return NULL;
        }
        hdr[hlen++] = (char)ch;
        if (hlen >= 4 && memcmp(hdr + hlen - 4, "\r\n\r\n", 4) == 0) break;
    }
    hdr[hlen] = '\0';
    if (!strstr(hdr, " 101 ")) {
        slog("[ws] HTTP upgrade rejected on %s: %.120s\n", host, hdr);
        SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
        return NULL;
    }
    sync_utc_from_http_date(hdr);

    stream_ws_t *ws = calloc(1, sizeof(*ws));
    ws->fd = fd;
    ws->ctx = ctx;
    ws->ssl = ssl;
    pthread_mutex_init(&ws->wr_mtx, NULL);
    slog("[ws] connected wss://%s:%u%s\n", host, (unsigned)port, path);
    return ws;
}

void stream_ws_close(stream_ws_t *ws) {
    if (!ws) return;
    ws->closed = 1;
    if (ws->ssl) {
        SSL_shutdown(ws->ssl);
        SSL_free(ws->ssl);
    }
    if (ws->ctx) SSL_CTX_free(ws->ctx);
    if (ws->fd >= 0) close(ws->fd);
    pthread_mutex_destroy(&ws->wr_mtx);
    free(ws);
}

static int ws_send_frame(stream_ws_t *ws, uint8_t op, const uint8_t *data, size_t len) {
    if (!ws || ws->closed) return -1;
    uint8_t hdr[14];
    size_t hlen = 0;
    hdr[hlen++] = (uint8_t)(0x80 | (op & 0x0f));
    if (len < 126) {
        hdr[hlen++] = (uint8_t)(0x80 | len);
    } else if (len <= 0xffff) {
        hdr[hlen++] = 0x80 | 126;
        hdr[hlen++] = (uint8_t)((len >> 8) & 0xff);
        hdr[hlen++] = (uint8_t)(len & 0xff);
    } else {
        hdr[hlen++] = 0x80 | 127;
        for (int i = 7; i >= 0; i--) {
            hdr[hlen++] = (uint8_t)(((uint64_t)len >> (i * 8)) & 0xff);
        }
    }
    uint8_t mask[4];
    RAND_bytes(mask, 4);
    memcpy(hdr + hlen, mask, 4);
    hlen += 4;

    uint8_t *masked = NULL;
    if (len > 0) {
        masked = malloc(len);
        if (!masked) return -1;
        for (size_t i = 0; i < len; i++) {
            masked[i] = data[i] ^ mask[i & 3];
        }
    }

    pthread_mutex_lock(&ws->wr_mtx);
    int rc = ssl_write_all(ws->ssl, hdr, hlen);
    if (rc == 0 && len > 0) {
        rc = ssl_write_all(ws->ssl, masked, len);
    }
    pthread_mutex_unlock(&ws->wr_mtx);

    free(masked);
    return rc;
}

int stream_ws_send_text(stream_ws_t *ws, const char *text, size_t len) {
    return ws_send_frame(ws, WS_OP_TEXT, (const uint8_t *)text, len);
}

int stream_ws_send_binary(stream_ws_t *ws, const uint8_t *data, size_t len) {
    return ws_send_frame(ws, WS_OP_BINARY, data, len);
}

int stream_ws_recv(stream_ws_t *ws, int timeout_ms,
                   uint8_t *out_op, uint8_t **out_buf, size_t *out_len,
                   uint16_t *out_close_code) {
    if (!ws || ws->closed) return -1;
    if (out_close_code) *out_close_code = 0;

    uint8_t *acc = NULL;
    size_t acc_len = 0;
    uint8_t msg_op = 0;

    for (;;) {
        if (SSL_pending(ws->ssl) == 0) {
            struct pollfd pfd = { .fd = ws->fd, .events = POLLIN, .revents = 0 };
            int pr = poll(&pfd, 1, acc ? 5000 : timeout_ms);
            if (pr == 0) {
                if (!acc) return 0;
                free(acc);
                return -1;
            }
            if (pr < 0) {
                if (errno == EINTR) continue;
                free(acc);
                return -1;
            }
            if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
                free(acc);
                return -1;
            }
        }

        uint8_t b[2];
        if (ssl_read_exact(ws->ssl, b, 2) != 0) {
            free(acc);
            return -1;
        }
        int fin = (b[0] & 0x80) != 0;
        uint8_t op = b[0] & 0x0f;
        int masked = (b[1] & 0x80) != 0;
        uint64_t plen = b[1] & 0x7f;

        if (plen == 126) {
            uint8_t ext[2];
            if (ssl_read_exact(ws->ssl, ext, 2) != 0) { free(acc); return -1; }
            plen = ((uint64_t)ext[0] << 8) | ext[1];
        } else if (plen == 127) {
            uint8_t ext[8];
            if (ssl_read_exact(ws->ssl, ext, 8) != 0) { free(acc); return -1; }
            plen = 0;
            for (int i = 0; i < 8; i++) plen = (plen << 8) | ext[i];
        }

        uint8_t mask[4] = {0};
        if (masked && ssl_read_exact(ws->ssl, mask, 4) != 0) {
            free(acc);
            return -1;
        }
        if (plen > (16ULL * 1024ULL * 1024ULL)) {
            free(acc);
            return -1;
        }

        uint8_t *payload = malloc((size_t)plen + 1);
        if (!payload) { free(acc); return -1; }
        if (plen > 0 && ssl_read_exact(ws->ssl, payload, (size_t)plen) != 0) {
            free(payload);
            free(acc);
            return -1;
        }
        if (masked) {
            for (size_t i = 0; i < (size_t)plen; i++) payload[i] ^= mask[i & 3];
        }
        payload[plen] = '\0';

        if (op == WS_OP_PING) {
            ws_send_frame(ws, WS_OP_PONG, payload, (size_t)plen);
            free(payload);
            continue;
        }
        if (op == WS_OP_PONG) {
            free(payload);
            continue;
        }
        if (op == WS_OP_CLOSE) {
            if (out_close_code && plen >= 2) {
                *out_close_code = (uint16_t)(((uint16_t)payload[0] << 8) | payload[1]);
            }
            free(payload);
            free(acc);
            ws->closed = 1;
            return -1;
        }

        if (op != WS_OP_CONT) msg_op = op;
        uint8_t *nb = realloc(acc, acc_len + (size_t)plen + 1);
        if (!nb) {
            free(payload);
            free(acc);
            return -1;
        }
        acc = nb;
        if (plen > 0) memcpy(acc + acc_len, payload, (size_t)plen);
        acc_len += (size_t)plen;
        acc[acc_len] = '\0';
        free(payload);

        if (fin) {
            *out_op = msg_op;
            *out_buf = acc;
            *out_len = acc_len;
            return 1;
        }
    }
}

/* Decode a chunked transfer-encoded body in place. Returns the decoded length. */
static size_t dechunk(char *buf, size_t len) {
    size_t in = 0, out = 0;
    while (in < len) {
        unsigned long n = strtoul(buf + in, NULL, 16);
        const char *eol = memchr(buf + in, '\n', len - in);
        if (!eol || n == 0) break;
        in = (size_t)(eol - buf) + 1;
        if (n > len - in) n = len - in;
        memmove(buf + out, buf + in, n);
        out += n;
        in += n;
        if (in < len && buf[in] == '\r') in++;
        if (in < len && buf[in] == '\n') in++;
    }
    buf[out] = '\0';
    return out;
}

int stream_https_request(const char *host, const char *method, const char *path,
                         const char *headers, const char *body,
                         char **out_body, size_t max_body) {
    *out_body = NULL;
    int fd;
    SSL_CTX *ctx;
    SSL *ssl;
    if (tls_open("https", host, 443, &fd, &ctx, &ssl) != 0) return -1;

    size_t blen = body ? strlen(body) : 0;
    /* The web client User-Agent unless the caller's headers bring their own. */
    int own_ua = headers && (!strncmp(headers, "User-Agent:", 11) || strstr(headers, "\r\nUser-Agent:"));
    const char *ua = own_ua ? "" : dng_ident_user_agent();
    /* Sized to fit: a solved CAPTCHA token alone can be several KB. */
    size_t hcap = 512 + strlen(method) + strlen(path) + strlen(host) +
                  strlen(ua) + (headers ? strlen(headers) : 0);
    char *hdr = malloc(hcap);
    int hl = hdr ? snprintf(hdr, hcap,
        "%s %s HTTP/1.1\r\n"
        "Host: %s\r\n"
        "%s%s%s"
        "%s"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n\r\n",
        method, path, host, own_ua ? "" : "User-Agent: ", ua, own_ua ? "" : "\r\n",
        headers ? headers : "", blen) : -1;
    int status = -1;
    char *resp = NULL;
    if (hl <= 0 || hl >= (int)hcap ||
        ssl_write_all(ssl, (const uint8_t *)hdr, (size_t)hl) != 0 ||
        (blen && ssl_write_all(ssl, (const uint8_t *)body, blen) != 0))
        goto out;

    /* Headers can be several KB (cookies, CSP); keep them inside the same buffer. */
    size_t cap = max_body + 16384, total = 0;
    resp = malloc(cap + 1);
    if (!resp) goto out;
    while (total < cap) {
        int n = SSL_read(ssl, resp + total, (int)(cap - total));
        if (n <= 0) {
            int err = SSL_get_error(ssl, n);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) { usleep(1000); continue; }
            break;
        }
        total += (size_t)n;
    }
    resp[total] = '\0';

    char *sep = strstr(resp, "\r\n\r\n");
    if (!sep || sscanf(resp, "HTTP/%*s %d", &status) != 1) { status = -1; goto out; }
    *sep = '\0';
    char *b = sep + 4;
    size_t len = total - (size_t)(b - resp);
    for (char *p = resp; (p = strstr(p, "\r\n")) != NULL; p += 2) {
        if (strncasecmp(p + 2, "Transfer-Encoding:", 18) == 0 && strstr(p + 2, "chunked")) {
            len = dechunk(b, len);
            break;
        }
    }
    memmove(resp, b, len);
    resp[len] = '\0';
    *out_body = resp;
    resp = NULL;

out:
    if (hdr) memset(hdr, 0, hcap); /* held the Authorization or CAPTCHA token */
    free(hdr);
    free(resp);
    SSL_shutdown(ssl);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    close(fd);
    return status;
}
