#ifndef STREAM_DAVE_H
#define STREAM_DAVE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct stream_dave stream_dave_t;

stream_dave_t *stream_dave_create(void);
void stream_dave_destroy(stream_dave_t *d);

/* Initialize or re-initialize DAVE session for a Go Live stream.
 * If protocol_version > 0, returns a malloc'd key package in *out_kp / *out_kp_len
 * (caller must free()) to send as binary OP 26.
 */
int stream_dave_init(stream_dave_t *d,
                     uint16_t protocol_version,
                     uint64_t rtc_channel_id,
                     const char *self_user_id,
                     uint32_t video_ssrc,
                     uint32_t audio_ssrc,
                     uint8_t **out_kp, size_t *out_kp_len);

void stream_dave_add_user(stream_dave_t *d, const char *user_id);
void stream_dave_remove_user(stream_dave_t *d, const char *user_id);

/* Binary OP 25: MLS external sender package */
void stream_dave_on_external_sender(stream_dave_t *d, const uint8_t *data, size_t len);

/* Binary OP 27: MLS proposals. If commit/welcome should be sent as binary OP 28,
 * sets *out_cw / *out_cw_len (caller must free()).
 */
void stream_dave_on_proposals(stream_dave_t *d, const uint8_t *data, size_t len,
                              uint8_t **out_cw, size_t *out_cw_len);

/* Binary OP 29: MLS announce commit transition (2-byte BE transition_id + commit).
 * Sets *out_transition_id, *out_send_ready (send JSON OP 23), *out_invalid (send OP 31 + reinit).
 */
void stream_dave_on_commit(stream_dave_t *d, const uint8_t *data, size_t len,
                           uint16_t *out_transition_id, int *out_send_ready, int *out_invalid);

/* Binary OP 30: MLS welcome (2-byte BE transition_id + welcome).
 * Same outputs as on_commit.
 */
void stream_dave_on_welcome(stream_dave_t *d, const uint8_t *data, size_t len,
                            uint16_t *out_transition_id, int *out_send_ready, int *out_invalid);

/* JSON OP 21: Prepare transition. Returns 1 if caller should send JSON OP 23. */
int stream_dave_prepare_transition(stream_dave_t *d, uint16_t transition_id, uint16_t protocol_version);

/* JSON OP 22: Execute transition -> swaps encryptor key ratchet / passthrough mode. */
void stream_dave_execute_transition(stream_dave_t *d, uint16_t transition_id);

/* JSON OP 24: Prepare epoch. If epoch == 1, re-inits and returns key package for OP 26. */
void stream_dave_prepare_epoch(stream_dave_t *d, uint16_t epoch, uint16_t protocol_version,
                               uint8_t **out_kp, size_t *out_kp_len);

/* Thread-safe frame encryption (H.264 Annex-B video or Opus audio).
 * Returns 0 on success.
 */
int stream_dave_encrypt(stream_dave_t *d, int is_video, uint32_t ssrc,
                        const uint8_t *in, size_t in_len,
                        uint8_t *out, size_t out_cap, size_t *out_len);

/* Current protocol version (0 = passthrough, 1 = DAVE E2EE active). */
uint16_t stream_dave_active_version(stream_dave_t *d);

#endif
