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
#include <time.h>
#include <unistd.h>

#define RTP_PT_H264          103
#define RTP_PT_H264_RTX      104 /* matches rtx_payload_type in SELECT_PROTOCOL */
#define RTP_PT_OPUS          120
#define H264_MAX_RTP_PAYLOAD 1150

/* RFC 4588 RTX cache: power-of-two ring indexed by (seq & (RTX_RING_SIZE - 1)).
 * Stores post-DAVE, pre-transport-AEAD video RTP payloads (~1.2 MB). */
#define RTX_RING_SIZE        1024u
#define RTX_RING_MASK        (RTX_RING_SIZE - 1u)
#define RTX_MIN_RESEND_MS    100
#define RTX_BUDGET_WINDOW_MS 5000
#define RTX_BUDGET_FLOOR     32u
#define RTCP_NACK_BATCH_MAX  256u

/* Byte-accurate leaky-bucket pacing for video packets (120 Mbit/s ceiling).
 * Sleeps only once accumulated pacing debt reaches PACE_MIN_SLEEP_US so small
 * multi-slice NALs don't over-sleep while large keyframes spread cleanly. */
#define PACE_RATE_BPS        120000000LL
#define PACE_WIRE_OVERHEAD   60u /* 12 RTP + 16 GCM tag + 4 nonce + 28 IP/UDP */
#define PACE_MIN_SLEEP_US    600LL

typedef struct {
    uint16_t len;        /* 0 = unoccupied */
    uint16_t seq;
    uint32_t ts;
    uint8_t  marker;
    uint8_t  nacked;     /* counted once in loss_lost, however often it is NACKed */
    int64_t  last_tx_ms; /* -1 until first retransmission */
    uint8_t  data[H264_MAX_RTP_PAYLOAD + 2];
} rtx_entry_t;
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
    uint32_t rtx_ssrc;

    uint16_t video_seq;
    uint16_t audio_seq;
    uint16_t rtx_seq;

    pthread_mutex_t tx_mtx;
    int has_key;
    EVP_AEAD_CTX aead;
    uint32_t nonce_counter;

    /* Accessed exclusively from video_pump_thread (send_h264 + poll_rtcp). */
    int64_t pace_deadline_us;
    int64_t pace_rate_bps; /* 0 = PACE_RATE_BPS; set with the video pump stopped */
    int64_t rtx_win_start_ms;
    uint32_t rtx_win_video;
    uint32_t rtx_prev_video;
    uint32_t rtx_win_sent;
    uint32_t loss_sent; /* video packets sent since stream_rtp_take_loss */
    uint32_t loss_lost; /* of those, how many the receiver NACKed at least once */
    stream_rtp_stats_t stats;
    rtx_entry_t rtx_ring[RTX_RING_SIZE];
};

static int64_t mono_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000LL + (int64_t)(ts.tv_nsec / 1000L);
}

static inline uint32_t get_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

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
                              uint32_t video_ssrc, uint32_t audio_ssrc,
                              uint32_t rtx_ssrc) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return NULL;

    int sndbuf = 2 * 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));

    stream_rtp_t *r = calloc(1, sizeof(*r));
    if (!r) { close(fd); return NULL; }
    r->fd = fd;
    r->video_ssrc = video_ssrc;
    r->audio_ssrc = audio_ssrc;
    r->rtx_ssrc = rtx_ssrc;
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
    slog("[rtp] UDP ready -> %s:%u (v_ssrc=%u a_ssrc=%u rtx_ssrc=%u)\n",
         ip, (unsigned)port, video_ssrc, audio_ssrc, rtx_ssrc);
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
    if (sent < 0 && (errno == ENOBUFS || errno == EAGAIN)) {
        /* Transient Wi-Fi/socket queue pressure: release lock for 1 ms and retry
         * the exact same already-sealed datagram once. */
        pthread_mutex_unlock(&r->tx_mtx);
        usleep(1000);
        pthread_mutex_lock(&r->tx_mtx);
        sent = (r->fd >= 0) ? send(r->fd, pkt, total, 0) : -1;
    }
    pthread_mutex_unlock(&r->tx_mtx);
    return (sent == (ssize_t)total) ? 0 : -1;
}

/* Video thread only: advance the 5 s RTX budget window, carrying over the
 * immediately preceding window's packet count so rollovers never hit 0. */
static void rtx_advance_window(stream_rtp_t *r, int64_t now_ms) {
    if (r->rtx_win_start_ms == 0) {
        r->rtx_win_start_ms = now_ms;
        return;
    }
    int64_t elapsed = now_ms - r->rtx_win_start_ms;
    if (elapsed >= RTX_BUDGET_WINDOW_MS) {
        r->rtx_prev_video = (elapsed < 2 * RTX_BUDGET_WINDOW_MS) ? r->rtx_win_video : 0;
        r->rtx_win_video = 0;
        r->rtx_win_sent = 0;
        r->rtx_win_start_ms = now_ms;
    }
}

/* Video thread only: byte-accurate leaky-bucket pacer. */
static void pace_video_bytes(stream_rtp_t *r, size_t payload_len) {
    int64_t now = mono_us();
    if (r->pace_deadline_us < now) {
        r->pace_deadline_us = now; /* idle/behind: never accumulate burst credit */
    }
    int64_t rate = r->pace_rate_bps > 0 ? r->pace_rate_bps : PACE_RATE_BPS;
    int64_t wire_bits = (int64_t)(payload_len + PACE_WIRE_OVERHEAD) * 8LL;
    r->pace_deadline_us += (wire_bits * 1000000LL) / rate;
    int64_t ahead = r->pace_deadline_us - now;
    if (ahead >= PACE_MIN_SLEEP_US) {
        usleep((useconds_t)ahead);
    }
}

/* Video thread only: cache a video RTP payload for RFC 4588 RTX, pace it, and send. */
static int send_video_pkt(stream_rtp_t *r, int marker, uint32_t ts,
                          const uint8_t *payload, size_t plen) {
    uint16_t seq = r->video_seq++;
    rtx_entry_t *e = &r->rtx_ring[seq & RTX_RING_MASK];
    if (plen <= sizeof(e->data)) {
        memcpy(e->data, payload, plen);
        e->len = (uint16_t)plen;
        e->seq = seq;
        e->ts = ts;
        e->marker = (uint8_t)(marker != 0);
        e->nacked = 0;
        e->last_tx_ms = -1;
    } else {
        e->len = 0;
    }

    rtx_advance_window(r, mono_us() / 1000LL);
    r->rtx_win_video++;
    r->stats.video_pkts++;
    r->loss_sent++;

    pace_video_bytes(r, plen);
    if (rtp_send_packet(r, RTP_PT_H264, marker, seq, ts, r->video_ssrc, payload, plen) != 0) {
        r->stats.send_err++;
        r->stats.last_errno = errno;
        return -1;
    }
    return 0;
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
    int had_err = 0;
    uint8_t fua[H264_MAX_RTP_PAYLOAD + 2];

    /* Continue sending remaining packets of the frame even if one fails so the
     * DAVE trailer/marker still arrives and the viewer can NACK a single gap. */
    for (int i = 0; i < nal_cnt; i++) {
        const uint8_t *nal = nal_ptr[i];
        size_t nlen = nal_len[i];
        int is_last_nal = (i == nal_cnt - 1);
        if (nlen == 0) continue;

        if (nlen <= H264_MAX_RTP_PAYLOAD) {
            /* Single NAL Unit Packet */
            if (send_video_pkt(r, is_last_nal, rtp_ts, nal, nlen) != 0) had_err = 1;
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

                int marker = (is_last_nal && last_frag);
                if (send_video_pkt(r, marker, rtp_ts, fua, chunk + 2) != 0) had_err = 1;
                pkts++;
                off += chunk;
                rem -= chunk;
                first = 0;
            }
        }
    }
    return had_err ? -1 : pkts;
}

int stream_rtp_send_opus(stream_rtp_t *r, const uint8_t *opus, size_t len, uint32_t rtp_ts) {
    if (!r || !opus || len == 0) return -1;
    uint16_t seq = r->audio_seq++;
    return rtp_send_packet(r, RTP_PT_OPUS, 0, seq, rtp_ts, r->audio_ssrc, opus, len);
}

/* Decrypt incoming aead_aes256_gcm_rtpsize RTCP:
 *   [8-byte RTCP header (AAD)][ciphertext + 16-byte GCM tag][4-byte BE nonce]
 * Returns plaintext compound RTCP length (including 8-byte header), or 0 on error. */
static size_t rtcp_decrypt(stream_rtp_t *r, const uint8_t *in, size_t len,
                           uint8_t *out, size_t cap) {
    if (len < 8 + 16 + 4 || cap < 8) return 0;
    size_t ct_len = len - 8 - 4;
    uint8_t nonce[12];
    memset(nonce, 0, sizeof(nonce));
    memcpy(nonce, in + len - 4, 4);

    size_t pt_len = 0;
    pthread_mutex_lock(&r->tx_mtx);
    int ok = r->has_key &&
             EVP_AEAD_CTX_open(&r->aead, out + 8, &pt_len, cap - 8,
                               nonce, sizeof(nonce),
                               in + 8, ct_len,
                               in, 8 /* AAD */);
    pthread_mutex_unlock(&r->tx_mtx);
    if (!ok) return 0;

    memcpy(out, in, 8);
    return 8 + pt_len;
}

/* Walk an RFC 3550 compound RTCP packet, extracting RFC 4585 generic NACK
 * sequence numbers for video_ssrc and PLI/FIR keyframe requests. */
static void rtcp_handle_compound(stream_rtp_t *r, const uint8_t *p, size_t len,
                                 uint16_t *nacks, size_t *n_nacks, int *need_kf) {
    while (len >= 4) {
        if ((p[0] >> 6) != 2) return; /* V != 2 */
        unsigned fmt = p[0] & 0x1fu;
        unsigned pt  = p[1];
        size_t pkt_len = 4u * ((size_t)(((unsigned)p[2] << 8) | p[3]) + 1u);
        if (pkt_len > len) return;

        size_t body_end = pkt_len;
        if (p[0] & 0x20u) { /* P bit */
            uint8_t pad = p[pkt_len - 1];
            if (pad == 0 || pad > pkt_len - 4) return;
            body_end -= pad;
        }

        if (pt == 205 && fmt == 1 && body_end >= 12 && get_be32(p + 8) == r->video_ssrc) {
            /* RFC 4585 Section 6.2.1 Generic NACK: FCI entries of (PID, BLP) */
            for (size_t off = 12; off + 4 <= body_end; off += 4) {
                uint16_t pid = (uint16_t)(((unsigned)p[off] << 8) | p[off + 1]);
                uint16_t blp = (uint16_t)(((unsigned)p[off + 2] << 8) | p[off + 3]);
                if (*n_nacks < RTCP_NACK_BATCH_MAX) nacks[(*n_nacks)++] = pid;
                for (unsigned b = 0; b < 16; b++) {
                    if ((blp & (1u << b)) && *n_nacks < RTCP_NACK_BATCH_MAX)
                        nacks[(*n_nacks)++] = (uint16_t)(pid + b + 1u);
                }
            }
        } else if (pt == 206 && (fmt == 1 || fmt == 4)) {
            *need_kf = 1;
        }

        p += pkt_len;
        len -= pkt_len;
    }
}

/* Video thread only: answer NACKed video sequence numbers with RFC 4588 RTX. */
static void rtx_send_nacks(stream_rtp_t *r, const uint16_t *nacks, size_t count) {
    if (!r->rtx_ssrc) return;
    int64_t now_ms = mono_us() / 1000LL;
    rtx_advance_window(r, now_ms);

    uint32_t ref_video = r->rtx_win_video > r->rtx_prev_video
                             ? r->rtx_win_video : r->rtx_prev_video;
    uint32_t budget = ref_video / 4u;
    if (budget < RTX_BUDGET_FLOOR) budget = RTX_BUDGET_FLOOR;

    uint8_t rtx_buf[2 + sizeof(((rtx_entry_t *)0)->data)];
    for (size_t i = 0; i < count; i++) {
        uint16_t seq = nacks[i];
        r->stats.nack_rx++;

        rtx_entry_t *e = &r->rtx_ring[seq & RTX_RING_MASK];
        if (e->len == 0 || e->seq != seq) {
            r->stats.rtx_miss++;
            continue;
        }
        if (!e->nacked) {
            e->nacked = 1;
            r->loss_lost++;
        }
        if ((e->last_tx_ms >= 0 && now_ms - e->last_tx_ms < RTX_MIN_RESEND_MS) ||
            r->rtx_win_sent >= budget) {
            r->stats.rtx_throttled++;
            continue;
        }

        put_be16(rtx_buf, e->seq); /* RFC 4588 OSN */
        memcpy(rtx_buf + 2, e->data, e->len);
        e->last_tx_ms = now_ms;
        r->rtx_win_sent++;

        pace_video_bytes(r, (size_t)e->len + 2u);
        if (rtp_send_packet(r, RTP_PT_H264_RTX, e->marker, r->rtx_seq++,
                            e->ts, r->rtx_ssrc, rtx_buf, (size_t)e->len + 2u) == 0) {
            r->stats.rtx_tx++;
        }
    }
}

int stream_rtp_poll_rtcp(stream_rtp_t *r) {
    if (!r || r->fd < 0) return 0;
    int need_keyframe = 0;
    uint8_t raw[1500], plain[1500];
    uint16_t nacks[RTCP_NACK_BATCH_MAX];

    for (int i = 0; i < 64; i++) {
        ssize_t n = recv(r->fd, raw, sizeof(raw), MSG_DONTWAIT);
        if (n <= 0) break;
        if (n < 8 || raw[1] < 200 || raw[1] > 206) continue;
        r->stats.rtcp_rx++;

        size_t plen = rtcp_decrypt(r, raw, (size_t)n, plain, sizeof(plain));
        if (plen == 0) {
            /* Fallback to clear-header PLI/FIR check if decryption fails. */
            r->stats.rtcp_decrypt_err++;
            unsigned fmt = raw[0] & 0x1fu;
            if (raw[1] == 206 && (fmt == 1 || fmt == 4)) need_keyframe = 1;
            continue;
        }

        size_t n_nacks = 0;
        rtcp_handle_compound(r, plain, plen, nacks, &n_nacks, &need_keyframe);
        if (n_nacks > 0) rtx_send_nacks(r, nacks, n_nacks);
    }
    return need_keyframe;
}

void stream_rtp_set_pace_rate(stream_rtp_t *r, uint32_t bps) {
    if (r) r->pace_rate_bps = (int64_t)bps;
}

void stream_rtp_take_loss(stream_rtp_t *r, uint32_t *sent, uint32_t *lost) {
    if (!r || !sent || !lost) return;
    *sent = r->loss_sent;
    *lost = r->loss_lost;
    r->loss_sent = r->loss_lost = 0;
}

void stream_rtp_take_stats(stream_rtp_t *r, stream_rtp_stats_t *out) {
    if (!r || !out) return;
    *out = r->stats;
    memset(&r->stats, 0, sizeof(r->stats));
}
