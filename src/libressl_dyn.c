#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <ps5/kernel.h>
#include <ps5/klog.h>
#include "libressl_dyn.h"

int sceKernelLoadStartModule(const char *path, size_t args, const void *argp,
                             uint32_t flags, const void *opt, int *res);

struct libressl_api g_ssl;
char g_ssl_err[160];

#define RESOLVE_NID(sym, nid) do { \
    intptr_t _a = kernel_dynlib_resolve(me, (uint32_t)h, (nid)); \
    if (!_a) { \
        snprintf(g_ssl_err, sizeof(g_ssl_err), "resolve(%s, %s) failed", #sym, (nid)); \
        klog_printf("[discord-ng] %s\n", g_ssl_err); \
        return -1; \
    } \
    *(void **)&g_ssl.sym = (void *)_a; \
} while (0)

int libressl_init(void) {
    if (g_ssl.loaded) return 0;
    memset(&g_ssl, 0, sizeof(g_ssl));
    g_ssl_err[0] = '\0';

    int res = 0;
    /* Preload libSceLibreSsl3 dependencies so all PLT imports (e.g. sceRandomGetRandomNumber) resolve */
    sceKernelLoadStartModule("/system/common/lib/libSceRandom.sprx", 0, NULL, 0, NULL, &res);
    sceKernelLoadStartModule("/system/common/lib/libSceNet.sprx", 0, NULL, 0, NULL, &res);
    sceKernelLoadStartModule("/system/common/lib/libSceRegMgr.sprx", 0, NULL, 0, NULL, &res);
    int h = sceKernelLoadStartModule("/system/common/lib/libSceLibreSsl3.sprx", 0, NULL, 0, NULL, &res);
    if (h < 0) {
        snprintf(g_ssl_err, sizeof(g_ssl_err), "LoadStartModule(libSceLibreSsl3.sprx) h=%#x res=%#x", h, res);
        klog_printf("[discord-ng] %s\n", g_ssl_err);
        return -1;
    }
    g_ssl.mod_handle = h;
    pid_t me = getpid();

    /* Initialize Sony's LibreSSL 3 memory pool (2 MiB) */
    int (*fn_sceLibreSslInit)(size_t) = (int (*)(size_t))kernel_dynlib_resolve(me, (uint32_t)h, "DWzAHSX9KW8");
    if (fn_sceLibreSslInit) {
        int irc = fn_sceLibreSslInit(2 * 1024 * 1024);
        klog_printf("[discord-ng] sceLibreSslInit(2M) rc=%#x\n", irc);
    }
    int (*fn_SSL_library_init)(void) = (int (*)(void))kernel_dynlib_resolve(me, (uint32_t)h, "8Ad6pf9G7cY");
    if (fn_SSL_library_init) fn_SSL_library_init();

    RESOLVE_NID(TLS_client_method,     "R3LE7Aiw2io");
    RESOLVE_NID(SSL_CTX_new,           "lhgt7StD7RM");
    RESOLVE_NID(SSL_CTX_free,          "rCPCMV9J+kw");
    RESOLVE_NID(SSL_new,               "D8Br9BnZoqo");
    RESOLVE_NID(SSL_free,              "gOmQbOkqJBE");
    RESOLVE_NID(SSL_set_fd,            "VLvKI1JQntk");
    RESOLVE_NID(SSL_ctrl,              "iGuym9i4NcU");
    RESOLVE_NID(SSL_connect,           "i9AvJK-l5Jk");
    RESOLVE_NID(SSL_read,              "lg5Z+eVXA-A");
    RESOLVE_NID(SSL_write,             "RG8VRsQoTls");
    RESOLVE_NID(SSL_pending,           "JlVFd422fsQ");

    RESOLVE_NID(RSA_new,               "kADEz2eAE7c");
    RESOLVE_NID(RSA_free,              "5zpup0URQoc");
    RESOLVE_NID(BN_new,                "NDsTaWhoVQI");
    RESOLVE_NID(BN_free,               "iEE4nhybTTw");
    RESOLVE_NID(BN_set_word,           "4ejAnR1Xpg8");
    RESOLVE_NID(RSA_generate_key_ex,   "NOsUmPti3g4");
    RESOLVE_NID(EVP_PKEY_new,          "LiZK5PkEeMY");
    RESOLVE_NID(EVP_PKEY_free,         "S7L4OYSnC0Q");
    RESOLVE_NID(EVP_PKEY_assign,       "gp5dGS14-pI");
    RESOLVE_NID(i2d_PUBKEY,            "A-Hs-8mau+8");
    RESOLVE_NID(EVP_PKEY_CTX_new,      "rHanQbFAxhg");
    RESOLVE_NID(EVP_PKEY_CTX_free,     "ulzAPWCIBkw");
    RESOLVE_NID(EVP_PKEY_decrypt_init, "ULXYAELxNqw");
    RESOLVE_NID(EVP_PKEY_CTX_ctrl,     "NHXXBidSb6Y");
    RESOLVE_NID(EVP_PKEY_decrypt,      "BUwiEkA1Qgc");

    RESOLVE_NID(EVP_sha256,            "1LBVOD6fQok");
    RESOLVE_NID(SHA256,                "ZUoKWZ2dJVo");
    RESOLVE_NID(RAND_bytes,            "iM-jh22O6cI");

    RESOLVE_NID(EVP_CIPHER_CTX_new,    "BZCFjYmSXCg");
    RESOLVE_NID(EVP_CIPHER_CTX_free,   "2q1DC47z1JM");
    RESOLVE_NID(EVP_aes_256_gcm,       "BCvXipfsDpg");
    RESOLVE_NID(EVP_EncryptInit_ex,    "SKlr+nCivO4");
    RESOLVE_NID(EVP_EncryptUpdate,     "OnoZKqFGNjA");
    RESOLVE_NID(EVP_EncryptFinal_ex,   "9x78-Zpc+XE");
    RESOLVE_NID(EVP_DecryptInit_ex,    "v6+-XI7oasY");
    RESOLVE_NID(EVP_DecryptUpdate,     "IXiXAHDFjeU");
    RESOLVE_NID(EVP_DecryptFinal_ex,   "urpDB9rHb4s");
    RESOLVE_NID(EVP_CIPHER_CTX_ctrl,   "loEDv3wwKmc");

    g_ssl.loaded = 1;
    return 0;
}
