#ifndef HBC_PATCH_H
#define HBC_PATCH_H

#include <stddef.h>
#include <stdint.h>

/* Check if a raw HBC v89 buffer is NPXS40036 (rnps-action-cards) and dynamically
 * patch its More module factory + VoiceChatButtons useMemo to inject the Go Live
 * PopupCTA button. Works across any firmware and any Sony CDN revision without
 * prebuilt deltas.
 *
 * Returns:
 *   1  = patched successfully (*out_buf malloc'd, *out_len set; caller frees)
 *   0  = valid HBC but NOT NPXS40036 (caller should negative-cache sourceHash)
 *  -1  = NPXS40036 detected, or invalid HBC, but patching failed (err_buf filled)
 */
int hbc_patch_voice_chat(const uint8_t *src, size_t src_len,
                         uint8_t **out_buf, size_t *out_len,
                         char *err_buf, size_t err_cap);

/* Check if a raw HBC v89 buffer is NPXS40297 (rnps-social-interaction-overlay)
 * and dynamically patch ActiveSpeakerOverlayContainer + DiscordSpeakersList so
 * our custom avatar/speaking-ring overlay renders on the native overlay layer.
 * Returns 1=patched, 0=not NPXS40297, -1=NPXS40297 but failed.
 */
int hbc_patch_overlay(const uint8_t *src, size_t src_len,
                      uint8_t **out_buf, size_t *out_len,
                      char *err_buf, size_t err_cap);

#endif
