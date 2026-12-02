/* Active PS5/PS4 game detector for Discord Rich Presence ("Playing <Game>").
 * Zero firmware-specific offsets: uses KERN_PROC_PROC (pid @ +72) + sceKernelGetAppInfo
 * + /system_data/priv/appmeta & /user/appmeta param.json / param.sfo.
 */
#include "presence.h"

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <sys/types.h>

extern int sceKernelGetAppInfo(pid_t pid, void *info);

static int json_extract_str_after(const char *p, const char *key, char *out, size_t cap) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *k = strstr(p, pat);
    if (!k) return -1;
    k = strchr(k + strlen(pat), ':');
    if (!k) return -1;
    k++;
    while (*k == ' ' || *k == '\t' || *k == '\r' || *k == '\n') k++;
    if (*k != '"') return -1;
    k++;
    size_t i = 0;
    while (*k && *k != '"' && i + 1 < cap) {
        if (*k == '\\' && k[1]) {
            k++;
            if (*k == 'n' || *k == 'r' || *k == 't') out[i++] = ' ';
            else out[i++] = *k;
        } else {
            out[i++] = *k;
        }
        k++;
    }
    out[i] = '\0';
    return (i > 0) ? 0 : -1;
}

static int read_title_from_param_json(const char *path, char *out, size_t cap) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    char *buf = (char *)malloc(65536);
    if (!buf) { fclose(f); return -1; }
    size_t n = fread(buf, 1, 65535, f);
    fclose(f);
    buf[n] = '\0';

    int rc = -1;
    const char *en = strstr(buf, "\"en-US\"");
    if (en) rc = json_extract_str_after(en, "titleName", out, cap);
    if (rc != 0) rc = json_extract_str_after(buf, "titleName", out, cap);
    free(buf);
    return rc;
}

static uint16_t rd16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }

static int read_title_from_param_sfo(const char *path, char *out, size_t cap) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    uint8_t *buf = (uint8_t *)malloc(16384);
    if (!buf) { fclose(f); return -1; }
    size_t n = fread(buf, 1, 16384, f);
    fclose(f);
    if (n < 20 || memcmp(buf, "\0PSF", 4) != 0) { free(buf); return -1; }

    uint32_t key_off  = rd32(buf + 0x08);
    uint32_t data_off = rd32(buf + 0x0c);
    uint32_t count    = rd32(buf + 0x10);
    int rc = -1;
    for (uint32_t i = 0; i < count && (20 + (i + 1) * 16) <= n; i++) {
        const uint8_t *e = buf + 20 + i * 16;
        uint16_t k_rel = rd16(e + 0);
        uint32_t d_len = rd32(e + 4);
        uint32_t d_rel = rd32(e + 12);
        if (key_off + k_rel >= n || data_off + d_rel >= n) continue;
        if (strcmp((const char *)(buf + key_off + k_rel), "TITLE") == 0) {
            size_t len = d_len;
            if (data_off + d_rel + len > n) len = n - (data_off + d_rel);
            if (len >= cap) len = cap - 1;
            memcpy(out, buf + data_off + d_rel, len);
            out[len] = '\0';
            while (len > 0 && (out[len - 1] == '\0' || out[len - 1] == '\n' || out[len - 1] == '\r'))
                out[--len] = '\0';
            if (len > 0) rc = 0;
            break;
        }
    }
    free(buf);
    return rc;
}

static void lookup_game_name(const char *tid, char *name_out, size_t cap) {
    char path[256];
    snprintf(path, sizeof(path), "/system_data/priv/appmeta/%s/param.json", tid);
    if (read_title_from_param_json(path, name_out, cap) == 0) return;
    snprintf(path, sizeof(path), "/user/appmeta/%s/param.json", tid);
    if (read_title_from_param_json(path, name_out, cap) == 0) return;
    snprintf(path, sizeof(path), "/system_data/priv/appmeta/%s/param.sfo", tid);
    if (read_title_from_param_sfo(path, name_out, cap) == 0) return;
    snprintf(path, sizeof(path), "/user/appmeta/%s/param.sfo", tid);
    if (read_title_from_param_sfo(path, name_out, cap) == 0) return;
    snprintf(name_out, cap, "%s", tid);
}

static int is_game_tid_at(const uint8_t *p) {
    if (memcmp(p, "PPSA", 4) != 0 && memcmp(p, "CUSA", 4) != 0 &&
        memcmp(p, "PPXA", 4) != 0 && memcmp(p, "CUSB", 4) != 0) {
        return 0;
    }
    for (int i = 4; i < 9; i++) {
        if (!isdigit((unsigned char)p[i])) return 0;
    }
    return (p[9] == '\0');
}

int presence_detect_game(char *tid_out, size_t tid_cap, char *name_out, size_t name_cap) {
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0 };
    size_t sz = 0;
    if (sysctl(mib, 4, NULL, &sz, NULL, 0) < 0 || !sz) return 0;
    uint8_t *buf = (uint8_t *)malloc(sz);
    if (!buf) return 0;

    int found = 0;
    if (sysctl(mib, 4, buf, &sz, NULL, 0) == 0) {
        size_t off = 0;
        while (off + 80 <= sz) {
            int32_t struct_sz = 0, pid = 0;
            memcpy(&struct_sz, buf + off, 4);
            memcpy(&pid, buf + off + 72 /* KP_PID_OFF */, 4);
            if (struct_sz <= 0 || off + (size_t)struct_sz > sz) break;
            if (pid > 1) {
                uint8_t raw[0x80];
                memset(raw, 0, sizeof(raw));
                if (sceKernelGetAppInfo((pid_t)pid, raw) == 0) {
                    /* Scan raw app_info (immune to packed/unpacked struct alignment across FWs) */
                    for (size_t k = 0; k + 10 <= 0x60; k++) {
                        if (is_game_tid_at(raw + k)) {
                            char tid[10];
                            memcpy(tid, raw + k, 9);
                            tid[9] = '\0';
                            snprintf(tid_out, tid_cap, "%s", tid);
                            lookup_game_name(tid, name_out, name_cap);
                            found = 1;
                            break;
                        }
                    }
                    if (found) break;
                }
            }
            off += (size_t)struct_sz;
        }
    }
    free(buf);
    if (!found) {
        if (tid_cap) tid_out[0] = '\0';
        if (name_cap) name_out[0] = '\0';
    }
    return found;
}
