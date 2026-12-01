/* Console-bound encrypted token vault (/data/discord_ng/vault.bin).
 * Uses AES-256-GCM (libSceLibreSsl3) with a key derived from the PS5's
 * OpenPsId + per-file random salt so copied files cannot be decrypted off-console.
 */
#ifndef VAULT_H
#define VAULT_H

#include <stdint.h>

#define VAULT_DIR   "/data/discord_ng"
#define VAULT_PATH  "/data/discord_ng/vault.bin"

struct vault_creds {
    uint32_t raw_mode;   /* 1 = raw user token, 0 = Bearer */
    char token[256];
    char username[64];
};

/* Load and decrypt credentials from VAULT_PATH. Returns 0 on success. */
int vault_load(struct vault_creds *out);

/* Encrypt and save credentials to VAULT_PATH (chmod 0600). Returns 0 on success. */
int vault_save(const struct vault_creds *creds);

/* Zero credentials buffer safely. */
void vault_zero(struct vault_creds *creds);

#endif
