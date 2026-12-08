#ifndef STREAM_GW_H
#define STREAM_GW_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    STREAM_STATE_IDLE = 0,
    STREAM_STATE_CONNECTING,
    STREAM_STATE_LIVE,
    STREAM_STATE_STOPPING,
    STREAM_STATE_ERROR,
} stream_state_t;

typedef struct stream_status {
    int gw_connected;
    char username[64];
    char user_id[32];
    char guild_id[32];
    char channel_id[32];
    int in_voice;
    char game_title_id[16];
    char game_title[128];

    stream_state_t state;
    int paused;
    char last_error[128];

    uint32_t width;
    uint32_t height;
    uint32_t fps;
    uint32_t bitrate;
    uint16_t dave_version;
    uint32_t viewer_count;

    uint64_t video_frames;
    uint64_t video_keyframes;
    uint64_t video_bytes;
    uint64_t audio_packets;
    uint64_t audio_bytes;
    uint32_t live_video_kbps;
    uint32_t live_fps;
    int vc_bridge_ready;
} stream_status_t;

/* Start the main Discord Gateway background thread (loads token from vault.bin). */
int stream_gw_start(void);

/* Stop everything cleanly. */
void stream_gw_stop_all(void);

/* Request Go Live stream start with chosen preset. Returns 0 if accepted. */
int stream_gw_request_start(uint32_t width, uint32_t height, uint32_t fps, uint32_t bitrate);

/* Request Go Live stream stop. */
void stream_gw_request_stop(void);

/* Snapshot current status for HTTP UI. */
void stream_gw_get_status(stream_status_t *out);

/* Register/clear the SceDiscordDaemon (libdiscord.sprx) bridge cave for
 * simultaneous PS5 Game Base voice + Go Live streaming.
 */
void stream_gw_set_daemon_bridge(int dd_pid, uint64_t dd_cave);

/* Cached guild/category/voice channel list (sorted in Discord category+position order).
 * Returns bytes written to out (excluding NUL), or -1 on error. */
int stream_gw_get_channels_json(char *out, size_t cap);

/* Queue a native PS5 Discord voice channel join/leave (polled by ShellUI Hermes hook). */
uint32_t stream_gw_request_vc_join(const char *guild_id, const char *channel_id);
uint32_t stream_gw_request_vc_leave(void);
int stream_gw_get_vc_cmd_json(char *out, size_t cap);
void stream_gw_ack_vc_cmd(uint32_t seq, int ok, const char *err);

/* Recent voice-channel / DM messages for the in-game overlay (JSON array). */
int stream_gw_get_chat_toasts_json(char *out, size_t cap);

#endif
