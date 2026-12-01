/* Dynamic loader for PS5's built-in /system/common/lib/libSceLibreSsl3.sprx.
 * Provides TLS client, RSA-2048 OAEP-SHA256, AES-256-GCM, SHA-256, and RAND_bytes
 * with zero static crypto bloat.
 */
#ifndef LIBRESSL_DYN_H
#define LIBRESSL_DYN_H

#include <stddef.h>
#include <stdint.h>

/* Standard OpenSSL 1.1 / LibreSSL 3 numeric constants */
#define LSSL_EVP_PKEY_RSA              6
#define LSSL_RSA_PKCS1_OAEP_PADDING    4
#define LSSL_EVP_PKEY_CTRL_RSA_PADDING 0x1001
#define LSSL_EVP_PKEY_CTRL_RSA_MGF1_MD 0x1005
#define LSSL_EVP_PKEY_CTRL_RSA_OAEP_MD 0x1009
#define LSSL_SSL_CTRL_SET_TLSEXT_HOST  55
#define LSSL_EVP_CTRL_GCM_SET_IVLEN    0x9
#define LSSL_EVP_CTRL_GCM_GET_TAG      0x10
#define LSSL_EVP_CTRL_GCM_SET_TAG      0x11

struct libressl_api {
    int loaded;
    int mod_handle;

    /* TLS */
    const void *(*TLS_client_method)(void);
    void *(*SSL_CTX_new)(const void *method);
    void  (*SSL_CTX_free)(void *ctx);
    void *(*SSL_new)(void *ctx);
    void  (*SSL_free)(void *ssl);
    int   (*SSL_set_fd)(void *ssl, int fd);
    long  (*SSL_ctrl)(void *ssl, int cmd, long larg, void *parg);
    int   (*SSL_connect)(void *ssl);
    int   (*SSL_read)(void *ssl, void *buf, int num);
    int   (*SSL_write)(void *ssl, const void *buf, int num);
    int   (*SSL_pending)(const void *ssl);

    /* RSA + EVP_PKEY */
    void *(*RSA_new)(void);
    void  (*RSA_free)(void *r);
    void *(*BN_new)(void);
    void  (*BN_free)(void *bn);
    int   (*BN_set_word)(void *bn, unsigned long w);
    int   (*RSA_generate_key_ex)(void *rsa, int bits, void *e, void *cb);
    void *(*EVP_PKEY_new)(void);
    void  (*EVP_PKEY_free)(void *pkey);
    int   (*EVP_PKEY_assign)(void *pkey, int type, void *key);
    int   (*i2d_PUBKEY)(void *pkey, unsigned char **pp);
    void *(*EVP_PKEY_CTX_new)(void *pkey, void *engine);
    void  (*EVP_PKEY_CTX_free)(void *ctx);
    int   (*EVP_PKEY_decrypt_init)(void *ctx);
    int   (*EVP_PKEY_CTX_ctrl)(void *ctx, int keytype, int optype, int cmd, int p1, void *p2);
    int   (*EVP_PKEY_decrypt)(void *ctx, unsigned char *out, size_t *outlen,
                              const unsigned char *in, size_t inlen);

    /* Hash + RNG + AES-256-GCM */
    const void *(*EVP_sha256)(void);
    unsigned char *(*SHA256)(const unsigned char *d, size_t n, unsigned char *md);
    int   (*RAND_bytes)(unsigned char *buf, int num);

    void *(*EVP_CIPHER_CTX_new)(void);
    void  (*EVP_CIPHER_CTX_free)(void *ctx);
    const void *(*EVP_aes_256_gcm)(void);
    int   (*EVP_EncryptInit_ex)(void *ctx, const void *type, void *impl,
                                const unsigned char *key, const unsigned char *iv);
    int   (*EVP_EncryptUpdate)(void *ctx, unsigned char *out, int *outl,
                               const unsigned char *in, int inl);
    int   (*EVP_EncryptFinal_ex)(void *ctx, unsigned char *out, int *outl);
    int   (*EVP_DecryptInit_ex)(void *ctx, const void *type, void *impl,
                                const unsigned char *key, const unsigned char *iv);
    int   (*EVP_DecryptUpdate)(void *ctx, unsigned char *out, int *outl,
                               const unsigned char *in, int inl);
    int   (*EVP_DecryptFinal_ex)(void *ctx, unsigned char *out, int *outl);
    int   (*EVP_CIPHER_CTX_ctrl)(void *ctx, int type, int arg, void *ptr);
};

extern struct libressl_api g_ssl;
extern char g_ssl_err[160];

int libressl_init(void);

#endif
