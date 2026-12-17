#ifndef STREAM_RTP_H
#define STREAM_RTP_H

#include <stddef.h>
#include <stdint.h>

typedef struct stream_rtp stream_rtp_t;

/* Per-interval video RTP/RTCP/RTX counters (video thread only). */
typedef struct {
    uint32_t video_pkts;
    uint32_t send_err;
    int      last_errno;
    uint32_t rtcp_rx;
    uint32_t rtcp_decrypt_err;
    uint32_t nack_rx;
    uint32_t rtx_tx;
    uint32_t rtx_miss;
    uint32_t rtx_throttled;
} stream_rtp_stats_t;

/* Create UDP socket connected to Discord SFU ip:port.
 * rtx_ssrc (0 to disable) is used for RFC 4588 video retransmissions (PT=104). */
stream_rtp_t *stream_rtp_open(const char *ip, uint16_t port,
                              uint32_t video_ssrc, uint32_t audio_ssrc,
                              uint32_t rtx_ssrc);

void stream_rtp_close(stream_rtp_t *r);

/* Run Discord 74-byte UDP IP Discovery to learn our external IP & port. */
int stream_rtp_ip_discovery(stream_rtp_t *r, uint32_t ssrc,
                            char out_ip[64], uint16_t *out_port);

/* Install the 32-byte secret_key from OP 4 SESSION_DESCRIPTION (aead_aes256_gcm_rtpsize). */
int stream_rtp_set_key(stream_rtp_t *r, const uint8_t key[32]);

/* Packetize an Annex-B H.264 frame (already DAVE-encrypted if DAVE active) into
 * RFC 6184 Single-NAL / FU-A RTP packets (PT=103), encrypt with aead_aes256_gcm_rtpsize,
 * and send over UDP.
 * Returns number of RTP packets sent, or <0 on error.
 */
int stream_rtp_send_h264(stream_rtp_t *r, const uint8_t *annexb, size_t len, uint32_t rtp_ts);

/* Send one Opus audio frame (already DAVE-encrypted if DAVE active) over RTP (PT=120). */
int stream_rtp_send_opus(stream_rtp_t *r, const uint8_t *opus, size_t len, uint32_t rtp_ts);

/* Non-blocking drain of incoming UDP packets (RTCP).
 * Decrypts RTCP, answers RFC 4585 generic NACKs via RFC 4588 RTX on rtx_ssrc,
 * and returns 1 if a PLI (PT=206 FMT=1) or FIR (PT=206 FMT=4) was received.
 */
int stream_rtp_poll_rtcp(stream_rtp_t *r);

/* Video (and RTX) pacing rate in bit/s on the wire; 0 restores the built-in
 * ceiling. Call only while the video pump is stopped. */
void stream_rtp_set_pace_rate(stream_rtp_t *r, uint32_t bps);

/* Video packets sent and, of those, how many the receiver NACKed at least once,
 * since the previous call; then clears both (video thread only). */
void stream_rtp_take_loss(stream_rtp_t *r, uint32_t *sent, uint32_t *lost);

/* Snapshot and clear per-interval RTP/RTCP/RTX counters (video thread only). */
void stream_rtp_take_stats(stream_rtp_t *r, stream_rtp_stats_t *out);

#endif
