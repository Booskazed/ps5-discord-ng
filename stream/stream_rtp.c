#include "stream_rtp.h"
#include "stream_log.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <openssl/aead.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define RTP_PT_H264 103
#define RTP_PT_OPUS 120
#define H264_MAX_RTP_PAYLOAD 1150
/* 13.60's hardware encoder slices every macroblock row, so one 1080p frame
 * carries ~70 NAL units (SPS+PPS+68 slices) instead of a handful. Keep enough
 * slots for the whole frame: send_h264 used to stop at 32, which dropped the
 * tail of every frame (and the DAVE supplemental trailer with it), leaving the
 * viewer with undecryptable video — black picture, audio fine, PLI storm. */
#define H264_MAX_NALS 1024

struct stream_rtp {
    int fd;
    struct sockaddr_in peer;
    uint32_t video_ssrc;
    uint32_t audio_ssrc;

    uint16_t video_seq;
    uint16_t audio_seq;

    pthread_mutex_t tx_mtx;
    int has_key;
    EVP_AEAD_CTX aead;
    uint32_t nonce_counter;
};

static inline void put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xff);
}
static inline void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xff);
}

stream_rtp_t *stream_rtp_open(const char *ip, uint16_t port,
                              uint32_t video_ssrc, uint32_t audio_ssrc) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return NULL;

    int sndbuf = 2 * 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));

    stream_rtp_t *r = calloc(1, sizeof(*r));
    if (!r) { close(fd); return NULL; }
    r->fd = fd;
    r->video_ssrc = video_ssrc;
    r->audio_ssrc = audio_ssrc;
    r->peer.sin_family = AF_INET;
    r->peer.sin_port = htons(port);
    if (inet_pton(AF_INET, ip, &r->peer.sin_addr) != 1) {
        slog("[rtp] invalid SFU IP: %s\n", ip);
        close(fd);
        free(r);
        return NULL;
    }

    if (connect(fd, (struct sockaddr *)&r->peer, sizeof(r->peer)) != 0) {
        slog("[rtp] UDP connect(%s:%u) failed: errno=%d\n", ip, (unsigned)port, errno);
        close(fd);
        free(r);
        return NULL;
    }

    pthread_mutex_init(&r->tx_mtx, NULL);
    EVP_AEAD_CTX_zero(&r->aead);
    slog("[rtp] UDP ready -> %s:%u (v_ssrc=%u a_ssrc=%u)\n",
         ip, (unsigned)port, video_ssrc, audio_ssrc);
    return r;
}

void stream_rtp_close(stream_rtp_t *r) {
    if (!r) return;
    pthread_mutex_lock(&r->tx_mtx);
    if (r->has_key) {
        EVP_AEAD_CTX_cleanup(&r->aead);
        r->has_key = 0;
    }
    if (r->fd >= 0) close(r->fd);
    r->fd = -1;
    pthread_mutex_unlock(&r->tx_mtx);
    pthread_mutex_destroy(&r->tx_mtx);
    free(r);
}

int stream_rtp_ip_discovery(stream_rtp_t *r, uint32_t ssrc,
                            char out_ip[64], uint16_t *out_port) {
    if (!r || r->fd < 0) return -1;
    uint8_t req[74];
    memset(req, 0, sizeof(req));
    put_be16(req + 0, 1);   /* Type: Request */
    put_be16(req + 2, 70);  /* Length */
    put_be32(req + 4, ssrc);

    for (int attempt = 0; attempt < 3; attempt++) {
        if (send(r->fd, req, sizeof(req), 0) != (ssize_t)sizeof(req)) {
            slog("[rtp] IP discovery send failed: errno=%d\n", errno);
            return -1;
        }
        struct pollfd pfd = { .fd = r->fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, 2000);
        if (pr <= 0) continue;

        uint8_t resp[128];
        ssize_t n = recv(r->fd, resp, sizeof(resp), 0);
        if (n >= 74 && resp[0] == 0 && resp[1] == 2) {
            memcpy(out_ip, resp + 8, 63);
            out_ip[63] = '\0';
            *out_port = (uint16_t)(((uint16_t)resp[72] << 8) | resp[73]);
            slog("[rtp] IP discovery -> %s:%u\n", out_ip, (unsigned)*out_port);
            return 0;
        }
    }
    slog("[rtp] IP discovery timed out\n");
    return -1;
}

int stream_rtp_set_key(stream_rtp_t *r, const uint8_t key[32]) {
    if (!r) return -1;
    pthread_mutex_lock(&r->tx_mtx);
    if (r->has_key) {
        EVP_AEAD_CTX_cleanup(&r->aead);
        r->has_key = 0;
    }
    if (!EVP_AEAD_CTX_init(&r->aead, EVP_aead_aes_256_gcm(), key, 32, 16, NULL)) {
        pthread_mutex_unlock(&r->tx_mtx);
        slog("[rtp] EVP_AEAD_CTX_init failed\n");
        return -1;
    }
    r->has_key = 1;
    r->nonce_counter = 0;
    pthread_mutex_unlock(&r->tx_mtx);
    slog("[rtp] aead_aes256_gcm_rtpsize key installed\n");
    return 0;
}

/* Seal and send one RTP packet under aead_aes256_gcm_rtpsize:
 *   [12-byte RTP header (AAD)][ciphertext + 16-byte GCM tag][4-byte BE counter]
 *   12-byte nonce = [4-byte BE counter, 0,0,0,0, 0,0,0,0]
 */
static int rtp_send_packet(stream_rtp_t *r, uint8_t pt, int marker,
                           uint16_t seq, uint32_t ts, uint32_t ssrc,
                           const uint8_t *payload, size_t plen) {
    uint8_t pkt[12 + 1400 + 16 + 4];
    if (plen > 1400) return -1;

    pkt[0] = 0x80; /* V=2, P=0, X=0, CC=0 */
    pkt[1] = (uint8_t)((marker ? 0x80 : 0x00) | (pt & 0x7f));
    put_be16(pkt + 2, seq);
    put_be32(pkt + 4, ts);
    put_be32(pkt + 8, ssrc);

    pthread_mutex_lock(&r->tx_mtx);
    if (!r->has_key || r->fd < 0) {
        pthread_mutex_unlock(&r->tx_mtx);
        return -1;
    }

    uint32_t ctr = ++r->nonce_counter;
    uint8_t nonce[12];
    memset(nonce, 0, sizeof(nonce));
    put_be32(nonce, ctr);

    size_t ct_len = 0;
    int ok = EVP_AEAD_CTX_seal(&r->aead,
                               pkt + 12, &ct_len, sizeof(pkt) - 12 - 4,
                               nonce, sizeof(nonce),
                               payload, plen,
                               pkt, 12 /* AAD = RTP header */);
    if (!ok) {
        pthread_mutex_unlock(&r->tx_mtx);
        return -1;
    }

    memcpy(pkt + 12 + ct_len, nonce, 4);
    size_t total = 12 + ct_len + 4;
    ssize_t sent = send(r->fd, pkt, total, 0);
    pthread_mutex_unlock(&r->tx_mtx);
    return (sent == (ssize_t)total) ? 0 : -1;
}

/* Find next Annex-B start code (00 00 01 or 00 00 00 01) starting at offset pos.
 * Returns offset of start code, or len if none found. Sets *sc_len to 3 or 4.
 */
static size_t find_start_code(const uint8_t *buf, size_t len, size_t pos, size_t *sc_len) {
    for (size_t i = pos; i + 3 <= len; i++) {
        if (buf[i] == 0 && buf[i + 1] == 0) {
            if (buf[i + 2] == 1) {
                *sc_len = 3;
                return i;
            }
            if (i + 4 <= len && buf[i + 2] == 0 && buf[i + 3] == 1) {
                *sc_len = 4;
                return i;
            }
        }
    }
    *sc_len = 0;
    return len;
}

int stream_rtp_send_h264(stream_rtp_t *r, const uint8_t *annexb, size_t len, uint32_t rtp_ts) {
    if (!r || !annexb || len == 0) return -1;

    /* Collect NAL unit slices in this frame. 13.60 sends one slice per
     * macroblock row (SPS + PPS + ~68 slices), not 1..4 NALs. */
    static const uint8_t *nal_ptr[H264_MAX_NALS];
    static size_t nal_len[H264_MAX_NALS];
    int nal_cnt = 0;

    size_t sc_len = 0;
    size_t pos = find_start_code(annexb, len, 0, &sc_len);
    if (pos == len) {
        /* Raw single NAL without start code */
        nal_ptr[0] = annexb;
        nal_len[0] = len;
        nal_cnt = 1;
    } else {
        int overflow = 0;
        while (pos < len) {
            size_t start = pos + sc_len;
            size_t next_sc_len = 0;
            size_t next = find_start_code(annexb, len, start, &next_sc_len);
            if (next > start) {
                if (nal_cnt >= H264_MAX_NALS) { overflow = 1; break; }
                nal_ptr[nal_cnt] = annexb + start;
                nal_len[nal_cnt] = next - start;
                nal_cnt++;
            }
            pos = next;
            sc_len = next_sc_len;
        }
        if (overflow) {
            /* More slices than the table holds. Send the frame as one unit:
             * every byte (including the DAVE trailer) stays in order, and the
             * receiving depacketizer reassembles it byte-for-byte. */
            nal_ptr[0] = annexb;
            nal_len[0] = len;
            nal_cnt = 1;
            slog("[rtp] H.264 frame exceeds %d NALs, sending as one unit\n",
                 H264_MAX_NALS);
        }
    }

    static int nals_logged;
    if (!nals_logged && nal_cnt > 1) {
        nals_logged = 1;
        slog("[rtp] H.264 frame carries %d NAL units\n", nal_cnt);
    }

    int pkts = 0;
    uint8_t fua[H264_MAX_RTP_PAYLOAD + 2];

    for (int i = 0; i < nal_cnt; i++) {
        const uint8_t *nal = nal_ptr[i];
        size_t nlen = nal_len[i];
        int is_last_nal = (i == nal_cnt - 1);
        if (nlen == 0) continue;

        if (nlen <= H264_MAX_RTP_PAYLOAD) {
            /* Single NAL Unit Packet */
            uint16_t seq = r->video_seq++;
            if (rtp_send_packet(r, RTP_PT_H264, is_last_nal, seq, rtp_ts, r->video_ssrc,
                                nal, nlen) != 0) {
                return -1;
            }
            pkts++;
        } else {
            /* RFC 6184 FU-A Fragmentation */
            uint8_t nal_hdr = nal[0];
            uint8_t fu_ind  = (uint8_t)((nal_hdr & 0xe0) | 28); /* F | NRI | Type=28 (FU-A) */
            uint8_t nal_type = nal_hdr & 0x1f;
            size_t off = 1;
            size_t rem = nlen - 1;
            int first = 1;

            while (rem > 0) {
                size_t chunk = rem > (H264_MAX_RTP_PAYLOAD - 2) ? (H264_MAX_RTP_PAYLOAD - 2) : rem;
                int last_frag = (chunk == rem);
                uint8_t fu_hdr = nal_type;
                if (first) fu_hdr |= 0x80;     /* S bit */
                if (last_frag) fu_hdr |= 0x40; /* E bit */

                fua[0] = fu_ind;
                fua[1] = fu_hdr;
                memcpy(fua + 2, nal + off, chunk);

                uint16_t seq = r->video_seq++;
                int marker = (is_last_nal && last_frag);
                if (rtp_send_packet(r, RTP_PT_H264, marker, seq, rtp_ts, r->video_ssrc,
                                    fua, chunk + 2) != 0) {
                    return -1;
                }
                pkts++;
                off += chunk;
                rem -= chunk;
                first = 0;
            }
        }
    }
    return pkts;
}

int stream_rtp_send_opus(stream_rtp_t *r, const uint8_t *opus, size_t len, uint32_t rtp_ts) {
    if (!r || !opus || len == 0) return -1;
    uint16_t seq = r->audio_seq++;
    return rtp_send_packet(r, RTP_PT_OPUS, 0, seq, rtp_ts, r->audio_ssrc, opus, len);
}

int stream_rtp_poll_rtcp(stream_rtp_t *r) {
    if (!r || r->fd < 0) return 0;
    int need_keyframe = 0;
    uint8_t buf[1500];

    for (int i = 0; i < 16; i++) {
        ssize_t n = recv(r->fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (n < 8) break;
        uint8_t pt = buf[1];
        uint8_t fmt = buf[0] & 0x1f;
        /* RTCP PSFB (PT=206): FMT=1 (PLI) or FMT=4 (FIR) */
        if (pt == 206 && (fmt == 1 || fmt == 4)) {
            need_keyframe = 1;
        }
    }
    return need_keyframe;
}
