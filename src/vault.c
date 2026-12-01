#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/sysctl.h>

#include "libressl_dyn.h"
#include "vault.h"

int sceKernelGetOpenPsId(uint8_t out[16]) __attribute__((weak));

static const uint8_t VAULT_MAGIC[8] = {'D','S','C','N','G','V','0','1'};

struct vault_file_hdr {
    uint8_t  magic[8];
    uint8_t  salt[16];
    uint8_t  iv[12];
    uint32_t ct_len;
    uint8_t  tag[16];
};

static void get_console_id(uint8_t out[16]) {
    memset(out, 0, 16);
    if (sceKernelGetOpenPsId && sceKernelGetOpenPsId(out) == 0) {
        int nz = 0;
        for (int i = 0; i < 16; i++) nz |= out[i];
        if (nz) return;
    }
    char uuid[64] = {0};
    size_t sz = sizeof(uuid);
    if (sysctlbyname("kern.hostuuid", uuid, &sz, NULL, 0) == 0 && sz > 0) {
        uint8_t h[32];
        g_ssl.SHA256((const uint8_t *)uuid, sz, h);
        memcpy(out, h, 16);
    }
}

static void derive_key(const uint8_t salt[16], uint8_t key[32]) {
    uint8_t psid[16];
    get_console_id(psid);
    const char *domain = "ps5-discord-ng-vault-v1";
    uint8_t material[64];
    size_t dlen = strlen(domain);
    memcpy(material, domain, dlen);
    memcpy(material + dlen, psid, 16);
    memcpy(material + dlen + 16, salt, 16);
    g_ssl.SHA256(material, dlen + 32, key);
    memset(material, 0, sizeof(material));
    memset(psid, 0, sizeof(psid));
}

void vault_zero(struct vault_creds *creds) {
    volatile uint8_t *p = (volatile uint8_t *)creds;
    for (size_t i = 0; i < sizeof(*creds); i++) p[i] = 0;
}

int vault_save(const struct vault_creds *creds) {
    if (!g_ssl.loaded && libressl_init() != 0) return -1;
    mkdir(VAULT_DIR, 0700);
    chmod(VAULT_DIR, 0700);

    struct vault_file_hdr hdr;
    memset(&hdr, 0, sizeof(hdr));
    memcpy(hdr.magic, VAULT_MAGIC, 8);
    if (g_ssl.RAND_bytes(hdr.salt, sizeof(hdr.salt)) != 1) return -1;
    if (g_ssl.RAND_bytes(hdr.iv, sizeof(hdr.iv)) != 1) return -1;

    uint8_t key[32];
    derive_key(hdr.salt, key);

    uint8_t ct[sizeof(*creds) + 32];
    int outl1 = 0, outl2 = 0;
    void *ctx = g_ssl.EVP_CIPHER_CTX_new();
    if (!ctx) { memset(key, 0, sizeof(key)); return -1; }

    int ok = 0;
    if (g_ssl.EVP_EncryptInit_ex(ctx, g_ssl.EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
        g_ssl.EVP_CIPHER_CTX_ctrl(ctx, LSSL_EVP_CTRL_GCM_SET_IVLEN, sizeof(hdr.iv), NULL) == 1 &&
        g_ssl.EVP_EncryptInit_ex(ctx, NULL, NULL, key, hdr.iv) == 1 &&
        g_ssl.EVP_EncryptUpdate(ctx, ct, &outl1, (const uint8_t *)creds, (int)sizeof(*creds)) == 1 &&
        g_ssl.EVP_EncryptFinal_ex(ctx, ct + outl1, &outl2) == 1 &&
        g_ssl.EVP_CIPHER_CTX_ctrl(ctx, LSSL_EVP_CTRL_GCM_GET_TAG, sizeof(hdr.tag), hdr.tag) == 1) {
        hdr.ct_len = (uint32_t)(outl1 + outl2);
        ok = 1;
    }
    g_ssl.EVP_CIPHER_CTX_free(ctx);
    memset(key, 0, sizeof(key));
    if (!ok) return -1;

    int fd = open(VAULT_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;
    ssize_t w1 = write(fd, &hdr, sizeof(hdr));
    ssize_t w2 = write(fd, ct, hdr.ct_len);
    close(fd);
    chmod(VAULT_PATH, 0600);
    return (w1 == (ssize_t)sizeof(hdr) && w2 == (ssize_t)hdr.ct_len) ? 0 : -1;
}

int vault_load(struct vault_creds *out) {
    if (!g_ssl.loaded && libressl_init() != 0) return -1;
    vault_zero(out);

    int fd = open(VAULT_PATH, O_RDONLY);
    if (fd < 0) return -1;
    struct vault_file_hdr hdr;
    if (read(fd, &hdr, sizeof(hdr)) != (ssize_t)sizeof(hdr)) { close(fd); return -1; }
    if (memcmp(hdr.magic, VAULT_MAGIC, 8) != 0 || hdr.ct_len != sizeof(*out)) {
        close(fd);
        return -1;
    }
    uint8_t ct[sizeof(*out)];
    if (read(fd, ct, hdr.ct_len) != (ssize_t)hdr.ct_len) { close(fd); return -1; }
    close(fd);

    uint8_t key[32];
    derive_key(hdr.salt, key);

    void *ctx = g_ssl.EVP_CIPHER_CTX_new();
    if (!ctx) { memset(key, 0, sizeof(key)); return -1; }

    int outl1 = 0, outl2 = 0, ok = 0;
    if (g_ssl.EVP_DecryptInit_ex(ctx, g_ssl.EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
        g_ssl.EVP_CIPHER_CTX_ctrl(ctx, LSSL_EVP_CTRL_GCM_SET_IVLEN, sizeof(hdr.iv), NULL) == 1 &&
        g_ssl.EVP_DecryptInit_ex(ctx, NULL, NULL, key, hdr.iv) == 1 &&
        g_ssl.EVP_DecryptUpdate(ctx, (uint8_t *)out, &outl1, ct, (int)hdr.ct_len) == 1 &&
        g_ssl.EVP_CIPHER_CTX_ctrl(ctx, LSSL_EVP_CTRL_GCM_SET_TAG, sizeof(hdr.tag), hdr.tag) == 1 &&
        g_ssl.EVP_DecryptFinal_ex(ctx, ((uint8_t *)out) + outl1, &outl2) == 1) {
        out->token[sizeof(out->token) - 1] = '\0';
        out->username[sizeof(out->username) - 1] = '\0';
        ok = (out->token[0] != '\0');
    }
    g_ssl.EVP_CIPHER_CTX_free(ctx);
    memset(key, 0, sizeof(key));
    if (!ok) {
        vault_zero(out);
        return -1;
    }
    return 0;
}
