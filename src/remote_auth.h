/* Discord Remote Auth v2 (QR Code Login) over libSceLibreSsl3 TLS + RSA-2048 OAEP-SHA256. */
#ifndef REMOTE_AUTH_H
#define REMOTE_AUTH_H

#include <stdint.h>

enum ra_state {
    RA_IDLE = 0,
    RA_CONNECTING = 1,
    RA_QR_READY = 2,     /* qr_url is ready to scan with Discord mobile app */
    RA_SCANNED = 3,      /* user scanned QR; waiting for confirmation on phone */
    RA_SUCCESS = 4,      /* token received and ready to save */
    RA_ERROR = 5,
    RA_CANCELLED = 6,
    RA_CAPTCHA = 7,      /* Discord wants an hCaptcha solved before it hands over the token */
};

struct ra_snapshot {
    enum ra_state state;
    char qr_url[256];
    char username[64];
    char error[128];
};

/* Start (or restart) a QR login session in a background thread. */
int remote_auth_start(void);

/* Stop any running QR session. */
void remote_auth_stop(void);

/* Copy current public status (never exposes token). */
void remote_auth_get_status(struct ra_snapshot *out);

/* If state == RA_SUCCESS, copies token + username into out buffers and returns 0. */
int remote_auth_take_result(char *token_out, size_t tok_cap, char *user_out, size_t user_cap);

/* If state == RA_CAPTCHA, copies the hCaptcha site key and rqdata the setup page
 * must show, and returns 0. */
int remote_auth_get_captcha(char *sitekey, size_t sk_cap, char *rqdata, size_t rq_cap);

/* Hand the solved hCaptcha token to the waiting sign-in. Returns 0 if a CAPTCHA
 * was pending and the token looks valid. */
int remote_auth_submit_captcha(const char *key);

#endif
