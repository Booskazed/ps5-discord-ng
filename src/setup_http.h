/* One-shot local setup HTTP server (port 8099) for Discord QR login + manual fallback.
 * Runs only when no valid vault.bin exists (or /data/discord-ng/reauth is present),
 * saves encrypted credentials to vault.bin, and shuts down immediately.
 */
#ifndef SETUP_HTTP_H
#define SETUP_HTTP_H

#include "vault.h"

#define SETUP_HTTP_PORT 8099

/* Blocks until the user completes QR or manual sign-in, saves to vault, and returns 0. */
int setup_http_run(struct vault_creds *out_creds);

#endif
