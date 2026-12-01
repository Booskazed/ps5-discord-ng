#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "libressl_dyn.h"
#include "remote_auth.h"

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_t g_thr;
static int g_running = 0;
static volatile int g_stop = 0;
static volatile int g_active_fd = -1;

static struct ra_snapshot g_snap;
static char g_token[256];

/* ---- Base64 / Base64url helpers ---- */
static const char B64_STD[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static const char B64_URL[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static size_t b64_encode(const uint8_t *in, size_t len, char *out, int url_no_pad) {
    const char *tbl = url_no_pad ? B64_URL : B64_STD;
    size_t i = 0, o = 0;
    while (i < len) {
        uint32_t a = in[i++];
        uint32_t b = (i < len) ? in[i++] : 0;
        uint32_t c = (i < len) ? in[i++] : 0;
        uint32_t tri = (a << 16) | (b << 8) | c;
        size_t rem = len - (i - ((i <= len) ? 0 : 0));
        (void)rem;
        out[o++] = tbl[(tri >> 18) & 63];
        out[o++] = tbl[(tri >> 12) & 63];
        out[o++] = tbl[(tri >> 6) & 63];
        out[o++] = tbl[tri & 63];
    }
    size_t mod = len % 3;
    if (mod == 1) {
        if (url_no_pad) o -= 2;
        else { out[o - 1] = '='; out[o - 2] = '='; }
    } else if (mod == 2) {
        if (url_no_pad) o -= 1;
        else out[o - 1] = '=';
    }
    out[o] = '\0';
    return o;
}

static int b64_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+' || c == '-') return 62;
    if (c == '/' || c == '_') return 63;
    return -1;
}

static size_t b64_decode(const char *in, uint8_t *out, size_t out_cap) {
    uint32_t val = 0;
    int bits = -8;
    size_t o = 0;
    for (const char *p = in; *p; p++) {
        if (*p == '=') break;
        int d = b64_val(*p);
        if (d < 0) continue;
        val = (val << 6) | (uint32_t)d;
        bits += 6;
        if (bits >= 0) {
            if (o < out_cap) out[o++] = (uint8_t)((val >> bits) & 0xff);
            bits -= 8;
        }
    }
    return o;
}

/* Extract JSON string field `"key":"value"` (no nested escapes needed for Discord RA fields) */
static int json_get_str(const char *json, const char *key, char *out, size_t cap) {
    char pat[96];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return -1;
    p += strlen(pat);
    while (*p == ' ' || *p == ':' || *p == '\t') p++;
    if (*p != '"') return -1;
    p++;
    size_t n = 0;
    while (*p && *p != '"' && n + 1 < cap) {
        if (*p == '\\' && p[1]) p++;
        out[n++] = *p++;
    }
    out[n] = '\0';
    return 0;
}

static int json_get_int(const char *json, const char *key, int *out) {
    char pat[96];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return -1;
    p += strlen(pat);
    while (*p == ' ' || *p == ':' || *p == '\t') p++;
    *out = atoi(p);
    return 0;
}

/* ---- TLS socket helpers ---- */
struct tls_conn {
    int fd;
    void *ctx;
    void *ssl;
};

static void tls_close(struct tls_conn *c) {
    if (c->ssl) { g_ssl.SSL_free(c->ssl); c->ssl = NULL; }
    if (c->ctx) { g_ssl.SSL_CTX_free(c->ctx); c->ctx = NULL; }
    if (c->fd >= 0) { close(c->fd); c->fd = -1; }
}

static int tls_connect(struct tls_conn *c, const char *host, const char *port) {
    memset(c, 0, sizeof(*c));
    c->fd = -1;

    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0 || !res) return -1;

    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) { freeaddrinfo(res); return -1; }
    struct timeval tv = { .tv_sec = 10, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
        close(fd);
        freeaddrinfo(res);
        return -1;
    }
    freeaddrinfo(res);
    c->fd = fd;

    c->ctx = g_ssl.SSL_CTX_new(g_ssl.TLS_client_method());
    if (!c->ctx) { tls_close(c); return -1; }
    c->ssl = g_ssl.SSL_new(c->ctx);
    if (!c->ssl) { tls_close(c); return -1; }
    g_ssl.SSL_set_fd(c->ssl, fd);
    g_ssl.SSL_ctrl(c->ssl, LSSL_SSL_CTRL_SET_TLSEXT_HOST, 0, (void *)host);
    if (g_ssl.SSL_connect(c->ssl) != 1) { tls_close(c); return -1; }
    return 0;
}

static int tls_write_all(struct tls_conn *c, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int n = g_ssl.SSL_write(c->ssl, buf + sent, (int)(len - sent));
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

static int tls_read_exact(struct tls_conn *c, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        int n = g_ssl.SSL_read(c->ssl, buf + got, (int)(len - got));
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

/* ---- WebSocket (RFC 6455) over TLS ---- */
static int ws_send_text(struct tls_conn *c, const char *msg) {
    size_t len = strlen(msg);
    uint8_t hdr[14];
    size_t hlen = 0;
    hdr[hlen++] = 0x81; /* FIN + text */
    if (len < 126) {
        hdr[hlen++] = (uint8_t)(0x80 | len);
    } else {
        hdr[hlen++] = 0x80 | 126;
        hdr[hlen++] = (uint8_t)((len >> 8) & 0xff);
        hdr[hlen++] = (uint8_t)(len & 0xff);
    }
    uint8_t mask[4];
    g_ssl.RAND_bytes(mask, 4);
    memcpy(hdr + hlen, mask, 4);
    hlen += 4;

    uint8_t *frame = malloc(hlen + len);
    if (!frame) return -1;
    memcpy(frame, hdr, hlen);
    for (size_t i = 0; i < len; i++) frame[hlen + i] = ((uint8_t)msg[i]) ^ mask[i & 3];
    int rc = tls_write_all(c, frame, hlen + len);
    free(frame);
    return rc;
}

static int ws_recv_frame(struct tls_conn *c, uint8_t *opcode_out, char *buf, size_t cap) {
    uint8_t h2[2];
    if (tls_read_exact(c, h2, 2) != 0) return -1;
    *opcode_out = h2[0] & 0x0f;
    int masked = (h2[1] >> 7) & 1;
    uint64_t plen = h2[1] & 0x7f;
    if (plen == 126) {
        uint8_t ext[2];
        if (tls_read_exact(c, ext, 2) != 0) return -1;
        plen = ((uint64_t)ext[0] << 8) | ext[1];
    } else if (plen == 127) {
        uint8_t ext[8];
        if (tls_read_exact(c, ext, 8) != 0) return -1;
        plen = 0;
        for (int i = 0; i < 8; i++) plen = (plen << 8) | ext[i];
    }
    uint8_t mask[4] = {0};
    if (masked && tls_read_exact(c, mask, 4) != 0) return -1;
    if (plen + 1 > cap) return -1;
    if (plen > 0 && tls_read_exact(c, (uint8_t *)buf, (size_t)plen) != 0) return -1;
    if (masked) {
        for (size_t i = 0; i < (size_t)plen; i++) buf[i] ^= mask[i & 3];
    }
    buf[plen] = '\0';
    return (int)plen;
}

/* ---- RSA-2048 OAEP-SHA256 decrypt ---- */
static int rsa_oaep_decrypt(void *pkey, const uint8_t *in, size_t inlen, uint8_t *out, size_t *outlen) {
    void *ctx = g_ssl.EVP_PKEY_CTX_new(pkey, NULL);
    if (!ctx) return -1;
    int ok = 0;
    const void *sha256 = g_ssl.EVP_sha256();
    if (g_ssl.EVP_PKEY_decrypt_init(ctx) == 1 &&
        g_ssl.EVP_PKEY_CTX_ctrl(ctx, LSSL_EVP_PKEY_RSA, -1, LSSL_EVP_PKEY_CTRL_RSA_PADDING, LSSL_RSA_PKCS1_OAEP_PADDING, NULL) == 1 &&
        g_ssl.EVP_PKEY_CTX_ctrl(ctx, LSSL_EVP_PKEY_RSA, -1, LSSL_EVP_PKEY_CTRL_RSA_OAEP_MD, 0, (void *)sha256) == 1 &&
        g_ssl.EVP_PKEY_CTX_ctrl(ctx, LSSL_EVP_PKEY_RSA, -1, LSSL_EVP_PKEY_CTRL_RSA_MGF1_MD, 0, (void *)sha256) == 1 &&
        g_ssl.EVP_PKEY_decrypt(ctx, out, outlen, in, inlen) == 1) {
        ok = 1;
    }
    g_ssl.EVP_PKEY_CTX_free(ctx);
    return ok ? 0 : -1;
}

/* Exchange ticket for encrypted_token via HTTPS POST */
static int exchange_ticket(const char *ticket, char *enc_tok_out, size_t cap,
                           char *err_out, size_t err_cap) {
    struct tls_conn c;
    if (tls_connect(&c, "discord.com", "443") != 0) {
        snprintf(err_out, err_cap, "Ticket exchange failed (TLS connect)");
        return -1;
    }

    char body[1280];
    int blen = snprintf(body, sizeof(body), "{\"ticket\":\"%s\"}", ticket);
    if (blen <= 0 || blen >= (int)sizeof(body)) {
        tls_close(&c);
        snprintf(err_out, err_cap, "Ticket exchange failed (ticket too long)");
        return -1;
    }

    char req[2048];
    int rlen = snprintf(req, sizeof(req),
        "POST /api/v9/users/@me/remote-auth/login HTTP/1.1\r\n"
        "Host: discord.com\r\n"
        "Origin: https://discord.com\r\n"
        "Referer: https://discord.com/login\r\n"
        "Accept: */*\r\n"
        "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: %d\r\n"
        "Connection: close\r\n\r\n%s", blen, body);

    if (rlen <= 0 || rlen >= (int)sizeof(req) ||
        tls_write_all(&c, (const uint8_t *)req, (size_t)rlen) != 0) {
        tls_close(&c);
        snprintf(err_out, err_cap, "Ticket exchange failed (HTTPS write)");
        return -1;
    }

    const size_t resp_cap = 16384;
    char *resp = malloc(resp_cap);
    if (!resp) {
        tls_close(&c);
        snprintf(err_out, err_cap, "Ticket exchange failed (OOM)");
        return -1;
    }

    size_t total = 0;
    while (total + 1 < resp_cap) {
        int n = g_ssl.SSL_read(c.ssl, resp + total, (int)(resp_cap - 1 - total));
        if (n <= 0) break;
        total += (size_t)n;
    }
    resp[total] = '\0';
    tls_close(&c);

    const char *jb = strstr(resp, "\r\n\r\n");
    if (!jb) {
        snprintf(err_out, err_cap, "Ticket exchange failed (empty/bad HTTP, %zu B)", total);
        free(resp);
        return -1;
    }

    int rc = json_get_str(jb + 4, "encrypted_token", enc_tok_out, cap);
    if (rc != 0) {
        /* Extract HTTP status line + body snippet for diagnosis */
        char status_line[48] = {0};
        const char *eol = strstr(resp, "\r\n");
        size_t slen = eol ? (size_t)(eol - resp) : strlen(resp);
        if (slen >= sizeof(status_line)) slen = sizeof(status_line) - 1;
        memcpy(status_line, resp, slen);

        const char *b = jb + 4;
        while (*b == ' ' || *b == '\r' || *b == '\n') b++;
        if (strstr(b, "captcha")) {
            snprintf(err_out, err_cap, "Discord requested CAPTCHA (%s) - use manual token below", status_line);
        } else {
            snprintf(err_out, err_cap, "Ticket exchange failed (%s): %.56s", status_line, b);
        }
        for (char *p = err_out; *p; p++) {
            if (*p == '"' || *p == '\\' || *p == '\r' || *p == '\n') *p = ' ';
        }
    }
    free(resp);
    return rc;
}

static void set_err(const char *msg) {
    pthread_mutex_lock(&g_mu);
    g_snap.state = RA_ERROR;
    snprintf(g_snap.error, sizeof(g_snap.error), "%s", msg);
    pthread_mutex_unlock(&g_mu);
}

static void *ra_worker(void *arg) {
    (void)arg;
    void *pkey = NULL;
    struct tls_conn c;
    memset(&c, 0, sizeof(c));
    c.fd = -1;

    if (!g_ssl.loaded && libressl_init() != 0) {
        set_err("Failed to load libSceLibreSsl3.sprx");
        goto cleanup;
    }

    /* 1. Generate ephemeral RSA-2048 keypair */
    void *rsa = g_ssl.RSA_new();
    void *bn = g_ssl.BN_new();
    if (!rsa || !bn) { set_err("RSA alloc failed"); goto cleanup; }
    g_ssl.BN_set_word(bn, 65537);
    if (g_ssl.RSA_generate_key_ex(rsa, 2048, bn, NULL) != 1) {
        g_ssl.BN_free(bn); g_ssl.RSA_free(rsa);
        set_err("RSA-2048 keygen failed");
        goto cleanup;
    }
    g_ssl.BN_free(bn);

    pkey = g_ssl.EVP_PKEY_new();
    if (!pkey || g_ssl.EVP_PKEY_assign(pkey, LSSL_EVP_PKEY_RSA, rsa) != 1) {
        g_ssl.RSA_free(rsa);
        set_err("EVP_PKEY_assign failed");
        goto cleanup;
    }

    uint8_t spki[512];
    uint8_t *spki_p = spki;
    int spki_len = g_ssl.i2d_PUBKEY(pkey, &spki_p);
    if (spki_len <= 0 || spki_len > (int)sizeof(spki)) {
        set_err("i2d_PUBKEY failed");
        goto cleanup;
    }
    char pub_b64[768];
    b64_encode(spki, (size_t)spki_len, pub_b64, 0);

    /* 2. Connect to wss://remote-auth-gateway.discord.gg/?v=2 */
    if (tls_connect(&c, "remote-auth-gateway.discord.gg", "443") != 0) {
        set_err("TLS connect to Discord Remote Auth failed");
        goto cleanup;
    }
    g_active_fd = c.fd;

    uint8_t ws_key_raw[16];
    char ws_key_b64[32];
    g_ssl.RAND_bytes(ws_key_raw, 16);
    b64_encode(ws_key_raw, 16, ws_key_b64, 0);

    char upgrade[512];
    int ulen = snprintf(upgrade, sizeof(upgrade),
        "GET /?v=2 HTTP/1.1\r\n"
        "Host: remote-auth-gateway.discord.gg\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: %s\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "Origin: https://discord.com\r\n"
        "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\n\r\n",
        ws_key_b64);
    if (tls_write_all(&c, (const uint8_t *)upgrade, (size_t)ulen) != 0) {
        set_err("WebSocket upgrade write failed");
        goto cleanup;
    }

    /* Read HTTP 101 response headers (Cloudflare headers can exceed 1024 bytes!) */
    char hdr[4096];
    size_t hpos = 0;
    while (hpos + 1 < sizeof(hdr)) {
        int n = g_ssl.SSL_read(c.ssl, hdr + hpos, 1);
        if (n <= 0) { set_err("WebSocket handshake failed"); goto cleanup; }
        hpos++;
        hdr[hpos] = '\0';
        if (hpos >= 4 && memcmp(hdr + hpos - 4, "\r\n\r\n", 4) == 0) break;
    }
    if (!strstr(hdr, " 101 ")) {
        set_err("Discord rejected WebSocket upgrade");
        goto cleanup;
    }

    /* Short read timeout so we can send heartbeats & honor g_stop */
    struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
    setsockopt(c.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    int hb_ms = 41250;
    time_t last_hb = time(NULL);
    char msg[4096];

    while (!g_stop) {
        time_t now = time(NULL);
        if ((int)(now - last_hb) * 1000 >= hb_ms) {
            if (ws_send_text(&c, "{\"op\":\"heartbeat\"}") != 0) break;
            last_hb = now;
        }

        uint8_t op = 0;
        int n = ws_recv_frame(&c, &op, msg, sizeof(msg));
        if (n < 0) {
            if (g_stop) break;
            if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
            set_err("Remote Auth connection closed");
            break;
        }
        if (op == 0x8) {
            set_err("QR session expired — click Refresh");
            break;
        }
        if (op != 0x1) continue;

        char jop[64] = {0};
        if (json_get_str(msg, "op", jop, sizeof(jop)) != 0) continue;

        if (strcmp(jop, "hello") == 0) {
            json_get_int(msg, "heartbeat_interval", &hb_ms);
            last_hb = time(NULL);
            char init_msg[1024];
            snprintf(init_msg, sizeof(init_msg),
                     "{\"op\":\"init\",\"encoded_public_key\":\"%s\"}", pub_b64);
            ws_send_text(&c, init_msg);
        } else if (strcmp(jop, "nonce_proof") == 0) {
            char enc_b64[512];
            if (json_get_str(msg, "encrypted_nonce", enc_b64, sizeof(enc_b64)) != 0) {
                set_err("Missing encrypted_nonce");
                break;
            }
            uint8_t ct[512], pt[256], hash[32];
            size_t ct_len = b64_decode(enc_b64, ct, sizeof(ct));
            size_t pt_len = sizeof(pt);
            if (rsa_oaep_decrypt(pkey, ct, ct_len, pt, &pt_len) != 0) {
                set_err("RSA nonce_proof decrypt failed");
                break;
            }
            g_ssl.SHA256(pt, pt_len, hash);
            char proof[64];
            b64_encode(hash, 32, proof, 1); /* base64url, no padding */
            char out_msg[256];
            snprintf(out_msg, sizeof(out_msg), "{\"op\":\"nonce_proof\",\"proof\":\"%s\"}", proof);
            ws_send_text(&c, out_msg);
        } else if (strcmp(jop, "pending_remote_init") == 0) {
            char fp[160];
            if (json_get_str(msg, "fingerprint", fp, sizeof(fp)) == 0) {
                pthread_mutex_lock(&g_mu);
                g_snap.state = RA_QR_READY;
                snprintf(g_snap.qr_url, sizeof(g_snap.qr_url), "https://discord.com/ra/%s", fp);
                pthread_mutex_unlock(&g_mu);
            }
        } else if (strcmp(jop, "pending_ticket") == 0) {
            char enc_u[512];
            char uname[64] = "Discord User";
            if (json_get_str(msg, "encrypted_user_payload", enc_u, sizeof(enc_u)) == 0) {
                uint8_t ct[512], pt[512];
                size_t ct_len = b64_decode(enc_u, ct, sizeof(ct));
                size_t pt_len = sizeof(pt) - 1; /* >= 256 (RSA_size) */
                if (rsa_oaep_decrypt(pkey, ct, ct_len, pt, &pt_len) == 0) {
                    pt[pt_len] = '\0';
                    /* Format: id:discrim:avatar_hash:username */
                    const char *p = (const char *)pt;
                    int colons = 0;
                    while (*p && colons < 3) { if (*p == ':') colons++; p++; }
                    if (colons == 3 && *p) snprintf(uname, sizeof(uname), "%s", p);
                }
            }
            pthread_mutex_lock(&g_mu);
            g_snap.state = RA_SCANNED;
            snprintf(g_snap.username, sizeof(g_snap.username), "%s", uname);
            pthread_mutex_unlock(&g_mu);
        } else if (strcmp(jop, "pending_login") == 0) {
            char ticket[1024], enc_tok[1024], err_msg[160] = "Ticket exchange failed";
            if (json_get_str(msg, "ticket", ticket, sizeof(ticket)) != 0) {
                set_err("Ticket missing in pending_login");
                break;
            }
            if (exchange_ticket(ticket, enc_tok, sizeof(enc_tok), err_msg, sizeof(err_msg)) != 0) {
                set_err(err_msg);
                break;
            }
            uint8_t ct[512], pt[512];
            size_t ct_len = b64_decode(enc_tok, ct, sizeof(ct));
            size_t pt_len = sizeof(pt) - 1; /* >= 256 (RSA_size) */
            if (rsa_oaep_decrypt(pkey, ct, ct_len, pt, &pt_len) != 0) {
                set_err("Token decrypt failed");
                break;
            }
            pt[pt_len] = '\0';
            pthread_mutex_lock(&g_mu);
            snprintf(g_token, sizeof(g_token), "%s", (const char *)pt);
            g_snap.state = RA_SUCCESS;
            pthread_mutex_unlock(&g_mu);
            memset(pt, 0, sizeof(pt));
            break;
        } else if (strcmp(jop, "cancel") == 0) {
            pthread_mutex_lock(&g_mu);
            g_snap.state = RA_CANCELLED;
            pthread_mutex_unlock(&g_mu);
            break;
        }
    }

cleanup:
    g_active_fd = -1;
    tls_close(&c);
    if (pkey) g_ssl.EVP_PKEY_free(pkey);
    pthread_mutex_lock(&g_mu);
    g_running = 0;
    pthread_mutex_unlock(&g_mu);
    return NULL;
}

int remote_auth_start(void) {
    remote_auth_stop();
    pthread_mutex_lock(&g_mu);
    memset(&g_snap, 0, sizeof(g_snap));
    memset(g_token, 0, sizeof(g_token));
    g_snap.state = RA_CONNECTING;
    g_stop = 0;
    g_running = 1;
    pthread_mutex_unlock(&g_mu);
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 512 * 1024);
    int prc = pthread_create(&g_thr, &attr, ra_worker, NULL);
    pthread_attr_destroy(&attr);
    if (prc != 0) {
        pthread_mutex_lock(&g_mu);
        g_running = 0;
        g_snap.state = RA_ERROR;
        snprintf(g_snap.error, sizeof(g_snap.error), "pthread_create failed");
        pthread_mutex_unlock(&g_mu);
        return -1;
    }
    return 0;
}

void remote_auth_stop(void) {
    pthread_mutex_lock(&g_mu);
    int was_running = g_running;
    g_stop = 1;
    int fd = g_active_fd;
    pthread_mutex_unlock(&g_mu);
    if (fd >= 0) shutdown(fd, SHUT_RDWR);
    if (was_running) pthread_join(g_thr, NULL);
}

void remote_auth_get_status(struct ra_snapshot *out) {
    pthread_mutex_lock(&g_mu);
    *out = g_snap;
    pthread_mutex_unlock(&g_mu);
}

int remote_auth_take_result(char *token_out, size_t tok_cap, char *user_out, size_t user_cap) {
    pthread_mutex_lock(&g_mu);
    if (g_snap.state != RA_SUCCESS || g_token[0] == '\0') {
        pthread_mutex_unlock(&g_mu);
        return -1;
    }
    snprintf(token_out, tok_cap, "%s", g_token);
    if (user_out && user_cap > 0) snprintf(user_out, user_cap, "%s", g_snap.username);
    memset(g_token, 0, sizeof(g_token));
    pthread_mutex_unlock(&g_mu);
    return 0;
}
