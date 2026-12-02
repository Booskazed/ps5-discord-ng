/* ps5-discord-dump.elf — Standalone no-PC PS5 firmware dumper for ps5-discord-ng.
 *
 * Runs directly on the PS5 (no PC, no ftpsrv, no ps5debug-NG required):
 *   1. Decrypts the 5 required system ELF/SPRX binaries via kernel MAP_SELF (0x80000).
 *   2. Scans SceShellUI memory via KERN_PROC_VMMAP + mdbg_copyout for NPXS40036.hbc.
 *   3. Packs all 6 files into ps5_discord_fw_<XX.YY>.zip (standard ZIP, store + CRC32).
 *   4. Saves to /mnt/usb0/ (if present) and /data/, AND hosts a phone-friendly
 *      1-tap download page on http://<ps5-ip>:8097/ (auto-exits on Done or 5 min).
 */
#include <arpa/inet.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/user.h>
#include <unistd.h>

#include <ps5/kernel.h>
#include <ps5/klog.h>
#include <ps5/mdbg.h>

#define DUMP_HTTP_PORT 8097
#define SUPERPAGE_SIZE 0x200000ULL
#define SELF_PS4_MAGIC 0x1D3D154Fu
#define SELF_PS5_MAGIC 0xEEF51454u
#define KP_PID_OFF     72

/* Kernel pager table (from ps5-payload-dev/ftpsrv self-prospero.c, FW 1.00 - 14.23) */
static intptr_t g_pager_table = 0;
static intptr_t g_pager_vnode = 0;
static intptr_t g_pager_self  = 0;

static void init_self_pager(void) {
    uint32_t hi = kernel_get_fw_version() >> 16;
    uintptr_t off = 0;
    switch (hi) {
        case 0x100: case 0x101: case 0x102: case 0x105: case 0x110: case 0x111: case 0x112: off = 0xC27C40; break;
        case 0x113: case 0x114: off = 0xC27CA0; break;
        case 0x200: off = 0xC4EF60; break;
        case 0x220: case 0x225: case 0x226: off = 0xC4EFA0; break;
        case 0x230: case 0x250: case 0x270: off = 0xC4F120; break;
        case 0x300: case 0x310: case 0x320: case 0x321: off = 0xCAF8C0; break;
        case 0x400: case 0x402: case 0x403: case 0x450: case 0x451: off = 0xD20840; break;
        case 0x500: case 0x502: case 0x510: case 0x550: off = 0xE0FEF0; break;
        case 0x600: case 0x602: case 0x650: off = 0xE30410; break;
        case 0x700: case 0x701: off = 0xE310C0; break;
        case 0x720: case 0x740: case 0x760: case 0x761: off = 0xE31180; break;
        case 0x800: case 0x820: case 0x840: case 0x860: off = 0xE31250; break;
        case 0x900: case 0x905: case 0x920: case 0x940: case 0x960: off = 0xDE0420; break;
        case 0x1000: case 0x1001: case 0x1020: case 0x1040: case 0x1060: off = 0xDE04F0; break;
        case 0x1100: case 0x1120: off = 0xDF1940; break;
        case 0x1140: case 0x1160: off = 0xDF1960; break;
        case 0x1200: case 0x1202: case 0x1220: case 0x1240: case 0x1260: case 0x1270: off = 0xDF2860; break;
        case 0x1300: case 0x1320: off = 0xE038D0; break;
        case 0x1340: case 0x1342: case 0x1360: off = 0xE03910; break;
        case 0x1400: case 0x1410: case 0x1420: case 0x1422: case 0x1423: off = 0xE13E00; break;
        default: return;
    }
    g_pager_table = KERNEL_ADDRESS_DATA_BASE + (intptr_t)off;
    g_pager_vnode = kernel_getlong(g_pager_table + 2 * 8);
    g_pager_self  = kernel_getlong(g_pager_table + 7 * 8);
}

static void *self_map_segment_ps5(int fd, const Elf64_Phdr *ph, size_t ind) {
    if (!g_pager_table || !g_pager_vnode || !g_pager_self) return MAP_FAILED;
    off_t offset = (off_t)((uint64_t)ind << 32);
    if (kernel_get_fw_version() >= 0x9000000u && ph->p_align > 0) {
        uint64_t aligned_vaddr = ph->p_vaddr & ~(ph->p_align - 1);
        offset |= (off_t)(aligned_vaddr & (SUPERPAGE_SIZE - 1));
    }
    if (kernel_setlong(g_pager_table + 2 * 8, g_pager_self)) return MAP_FAILED;
    void *data = mmap(0, ph->p_filesz, PROT_READ, MAP_PRIVATE | MAP_ALIGNED(ph->p_align), fd, offset);
    kernel_setlong(g_pager_table + 2 * 8, g_pager_vnode);
    return data;
}

/* ---- PS5 notification helper ---- */
typedef struct notify_req {
    char reserved[45];
    char message[3075];
} notify_req_t;

extern int sceKernelSendNotificationRequest(int device, notify_req_t *req, size_t size, int blocking);

static void ps5_notify(const char *msg) {
    notify_req_t req;
    memset(&req, 0, sizeof(req));
    snprintf(req.message, sizeof(req.message), "%s", msg);
    sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
}

/* ---- Local IP discovery ---- */
static void get_local_ip(char *out, size_t cap) {
    snprintf(out, cap, "<ps5-ip>");
    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0) return;
    for (struct ifaddrs *ifa = ifap; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
        struct sockaddr_in *sin = (struct sockaddr_in *)ifa->ifa_addr;
        uint32_t ip = ntohl(sin->sin_addr.s_addr);
        if ((ip >> 24) == 127 || ip == 0) continue;
        inet_ntop(AF_INET, &sin->sin_addr, out, (socklen_t)cap);
        break;
    }
    freeifaddrs(ifap);
}

/* ---- SELF decryption (MAP_SELF + mlock) ---- */
typedef struct self_head {
    uint32_t magic;
    uint8_t  version, mode, endian, attrs;
    uint32_t key_type;
    uint16_t header_size, meta_size;
    uint64_t file_size;
    uint16_t num_entries, flags;
    uint32_t pad;
} self_head_t;

typedef struct __attribute__((packed)) self_entry {
    uint64_t props;
    uint64_t offset;
    uint64_t enc_size;
    uint64_t dec_size;
} self_entry_t;

static int pread_all(int fd, void *buf, size_t len, off_t off) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < len) {
        ssize_t n = pread(fd, p + got, len - got, off + (off_t)got);
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

static uint8_t *decrypt_self_to_mem(const char *path, size_t *out_len) {
    *out_len = 0;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;

    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < (off_t)sizeof(self_head_t)) {
        close(fd);
        return NULL;
    }

    self_head_t head;
    if (pread_all(fd, &head, sizeof(head), 0) != 0) { close(fd); return NULL; }

    /* Already a plaintext ELF? */
    if (head.magic == 0x464C457Fu) {
        uint8_t *raw = (uint8_t *)malloc((size_t)st.st_size);
        if (raw && pread_all(fd, raw, (size_t)st.st_size, 0) == 0) {
            *out_len = (size_t)st.st_size;
            close(fd);
            return raw;
        }
        free(raw);
        close(fd);
        return NULL;
    }

    if (head.magic != SELF_PS4_MAGIC && head.magic != SELF_PS5_MAGIC) {
        close(fd);
        return NULL;
    }

    size_t ent_bytes = (size_t)head.num_entries * sizeof(self_entry_t);
    self_entry_t *entries = (self_entry_t *)malloc(ent_bytes ? ent_bytes : 1);
    if (!entries) { close(fd); return NULL; }
    if (pread_all(fd, entries, ent_bytes, (off_t)sizeof(head)) != 0) {
        free(entries); close(fd); return NULL;
    }

    off_t elf_off = (off_t)(sizeof(head) + ent_bytes);
    Elf64_Ehdr ehdr;
    if (pread_all(fd, &ehdr, sizeof(ehdr), elf_off) != 0 ||
        memcmp(ehdr.e_ident, "\x7f""ELF", 4) != 0) {
        free(entries); close(fd); return NULL;
    }

    size_t ph_bytes = (size_t)ehdr.e_phnum * sizeof(Elf64_Phdr);
    Elf64_Phdr *phdrs = (Elf64_Phdr *)malloc(ph_bytes ? ph_bytes : 1);
    if (!phdrs) { free(entries); close(fd); return NULL; }
    if (pread_all(fd, phdrs, ph_bytes, elf_off + (off_t)ehdr.e_phoff) != 0) {
        free(phdrs); free(entries); close(fd); return NULL;
    }

    size_t elf_size = (size_t)(ehdr.e_phoff + ph_bytes);
    for (int i = 0; i < ehdr.e_phnum; i++) {
        size_t end = (size_t)(phdrs[i].p_offset + phdrs[i].p_filesz);
        if (end > elf_size) elf_size = end;
    }

    uint8_t *elf = (uint8_t *)calloc(1, elf_size);
    if (!elf) { free(phdrs); free(entries); close(fd); return NULL; }

    /* Strip section header pointers (SELF does not preserve shdrs) */
    Elf64_Ehdr ehdr_out = ehdr;
    ehdr_out.e_shoff = 0;
    ehdr_out.e_shnum = 0;
    ehdr_out.e_shstrndx = 0;
    memcpy(elf, &ehdr_out, sizeof(ehdr_out));
    memcpy(elf + ehdr.e_phoff, phdrs, ph_bytes);

    int ok = 1;
    for (int i = 0; i < ehdr.e_phnum; i++) {
        const Elf64_Phdr *ph = &phdrs[i];
        if (ph->p_filesz == 0) continue;

        if (ph->p_type == 0x6fffff01u) {
            pread_all(fd, elf + ph->p_offset, ph->p_filesz, (off_t)head.file_size);
            continue;
        }

        const self_entry_t *ent = NULL;
        for (int j = 0; j < head.num_entries; j++) {
            uint64_t pr = entries[j].props;
            int has_blocks = (int)((pr >> 11) & 1u);
            uint16_t seg_idx = (uint16_t)((pr >> 20) & 0xffffu);
            if (has_blocks && seg_idx == (uint16_t)i) {
                ent = &entries[j];
                break;
            }
        }
        if (!ent) continue;

        int is_enc  = (int)((ent->props >> 1) & 1u);
        int is_comp = (int)((ent->props >> 3) & 1u);
        if (is_enc || is_comp) {
            void *seg = self_map_segment_ps5(fd, ph, (size_t)i);
            if (seg == MAP_FAILED) { ok = 0; break; }
            if (mlock(seg, ph->p_filesz) != 0) {
                munmap(seg, ph->p_filesz);
                ok = 0;
                break;
            }
            memcpy(elf + ph->p_offset, seg, ph->p_filesz);
            munmap(seg, ph->p_filesz);
        } else {
            if (pread_all(fd, elf + ph->p_offset, ph->p_filesz, (off_t)ent->offset) != 0) {
                ok = 0;
                break;
            }
        }
    }

    free(phdrs);
    free(entries);
    close(fd);
    if (!ok) { free(elf); return NULL; }
    *out_len = elf_size;
    return elf;
}

/* Decrypt SELF/SPRX if signed, otherwise read raw file bytes (up to 256 MB) */
static uint8_t *dump_file_or_self(const char *path, size_t *out_len, int *was_self) {
    *out_len = 0;
    if (was_self) *was_self = 0;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > 256LL * 1024 * 1024) {
        close(fd);
        return NULL;
    }
    uint32_t magic = 0;
    if (st.st_size >= 4 && pread_all(fd, &magic, 4, 0) == 0 &&
        (magic == SELF_PS4_MAGIC || magic == SELF_PS5_MAGIC)) {
        close(fd);
        if (was_self) *was_self = 1;
        return decrypt_self_to_mem(path, out_len);
    }
    uint8_t *raw = (uint8_t *)malloc((size_t)st.st_size);
    if (!raw) { close(fd); return NULL; }
    if (pread_all(fd, raw, (size_t)st.st_size, 0) != 0) {
        free(raw);
        close(fd);
        return NULL;
    }
    close(fd);
    *out_len = (size_t)st.st_size;
    return raw;
}

/* ---- Find SceShellUI & dump NPXS40036.hbc from memory ---- */
static pid_t find_pid(const char *comm) {
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0 };
    size_t sz = 0, nl = strlen(comm);
    if (sysctl(mib, 4, NULL, &sz, NULL, 0) != 0 || !sz) return -1;
    uint8_t *buf = (uint8_t *)malloc(sz);
    if (!buf) return -1;
    pid_t found = -1;
    if (sysctl(mib, 4, buf, &sz, NULL, 0) == 0) {
        size_t off = 0;
        while (off + 80 <= sz) {
            int32_t ssz = 0, pid = 0;
            memcpy(&ssz, buf + off, 4);
            memcpy(&pid, buf + off + KP_PID_OFF, 4);
            if (ssz <= 0 || off + (size_t)ssz > sz) break;
            for (int i = 0; i + (int)nl + 1 <= ssz; i++) {
                if (buf[off + i] == (uint8_t)comm[0] &&
                    memcmp(buf + off + i, comm, nl) == 0 &&
                    buf[off + i + nl] == 0) {
                    found = (pid_t)pid;
                    break;
                }
            }
            if (found > 0) break;
            off += (size_t)ssz;
        }
    }
    free(buf);
    return found;
}

static const uint8_t *mem_find(const uint8_t *hay, size_t hlen, const void *ndl, size_t nlen) {
    if (nlen == 0 || hlen < nlen) return NULL;
    const uint8_t *p = (const uint8_t *)ndl;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        if (hay[i] == p[0] && memcmp(hay + i, p, nlen) == 0) return hay + i;
    }
    return NULL;
}

static int scan_buffer_for_ac(pid_t pid, uint64_t base_addr, uint64_t map_end,
                              const uint8_t *buf, size_t len,
                              uint8_t **out_hbc, size_t *out_len) {
    static const uint8_t HBC_MAGIC[8] = { 0xc6, 0x1f, 0xbc, 0x03, 0xc1, 0x03, 0x19, 0x1f };
    const size_t CHUNK = 0x40000u;
    const uint8_t *hit = buf;
    size_t rem = len;
    while ((hit = mem_find(hit, rem, HBC_MAGIC, 8)) != NULL) {
        uint64_t haddr = base_addr + (uint64_t)(hit - buf);
        uint8_t hdr[40];
        if (haddr + 40 <= map_end && mdbg_copyout(pid, (intptr_t)haddr, hdr, 40) == 0) {
            uint32_t ver = 0, flen = 0;
            memcpy(&ver, hdr + 8, 4);
            memcpy(&flen, hdr + 32, 4);
            if (ver >= 70 && ver <= 120 && flen >= 0x200000u && flen <= 0x1400000u && haddr + flen <= map_end) {
                uint8_t *hbc = (uint8_t *)malloc(flen);
                if (hbc) {
                    int ok = 1;
                    for (size_t o = 0; o < flen; o += CHUNK) {
                        size_t cn = (flen - o > CHUNK) ? CHUNK : (flen - o);
                        if (mdbg_copyout(pid, (intptr_t)(haddr + o), hbc + o, cn) != 0) { ok = 0; break; }
                    }
                    if (ok &&
                        !mem_find(hbc, flen, "__dngVcInit", 11) &&
                        mem_find(hbc, flen, "RealTimeCommunicationCard", 25) &&
                        mem_find(hbc, flen, "exit-party-cta-button", 21) &&
                        mem_find(hbc, flen, "option-cta-button", 17)) {
                        *out_hbc = hbc;
                        *out_len = flen;
                        return 1;
                    }
                    free(hbc);
                }
            }
        }
        size_t adv = (size_t)(hit - buf) + 8;
        if (adv >= len) break;
        hit = buf + adv;
        rem = len - adv;
    }
    return 0;
}

static uint8_t *dump_npxs40036_from_shellui(size_t *out_len) {
    *out_len = 0;
    pid_t pid = find_pid("SceShellUI");
    if (pid <= 0) return NULL;

    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_VMMAP, pid };
    size_t sz = 0;
    if (sysctl(mib, 4, NULL, &sz, NULL, 0) != 0 || !sz) return NULL;
    uint8_t *vbuf = (uint8_t *)malloc(sz);
    if (!vbuf) return NULL;
    if (sysctl(mib, 4, vbuf, &sz, NULL, 0) != 0) { free(vbuf); return NULL; }

    const size_t CHUNK = 0x40000u;
    const size_t PAGE  = 0x4000u;
    uint8_t *tmp = (uint8_t *)malloc(CHUNK);
    if (!tmp) { free(vbuf); return NULL; }

    uint8_t *result = NULL;
    size_t off = 0;
    while (off + sizeof(struct kinfo_vmentry) <= sz && !result) {
        struct kinfo_vmentry *kve = (struct kinfo_vmentry *)(vbuf + off);
        if (kve->kve_structsize <= 0) break;
        uint64_t start = kve->kve_start;
        uint64_t end   = kve->kve_end;
        uint64_t rsz   = (end > start) ? (end - start) : 0;
        if ((kve->kve_protection & KVME_PROT_READ) && rsz >= 0x200000ULL && rsz <= 0x80000000ULL) {
            for (uint64_t pos = start; pos < end && !result; pos += CHUNK) {
                size_t n = (end - pos > CHUNK) ? CHUNK : (size_t)(end - pos);
                if (mdbg_copyout(pid, (intptr_t)pos, tmp, n) == 0) {
                    scan_buffer_for_ac(pid, pos, end, tmp, n, &result, out_len);
                } else {
                    /* Sparse region (e.g. SceMimalloc guard pages): fall back to 16KB PS5 pages */
                    for (uint64_t p = pos; p < pos + n && !result; p += PAGE) {
                        size_t pn = (pos + n - p > PAGE) ? PAGE : (size_t)(pos + n - p);
                        if (mdbg_copyout(pid, (intptr_t)p, tmp, pn) == 0) {
                            scan_buffer_for_ac(pid, p, end, tmp, pn, &result, out_len);
                        }
                    }
                }
            }
        }
        off += (size_t)kve->kve_structsize;
    }

    free(tmp);
    free(vbuf);
    return result;
}

/* ---- Standard store-only ZIP writer (CRC32, zero dependencies) ---- */
static uint32_t crc32_calc(const uint8_t *data, size_t len) {
    uint32_t crc = 0xffffffffu;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int b = 0; b < 8; b++) {
            crc = (crc >> 1) ^ (0xedb88320u & (uint32_t)-(int32_t)(crc & 1u));
        }
    }
    return ~crc;
}

struct zip_entry {
    char     name[160];
    uint8_t *data;
    size_t   len;
    uint32_t crc;
    uint32_t lfh_off;
    int      ok;
};

static inline void w16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
static inline void w32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }

static uint8_t *build_zip(struct zip_entry *ents, int count, size_t *out_len) {
    size_t total = 22;
    for (int i = 0; i < count; i++) {
        if (!ents[i].ok) continue;
        size_t nl = strlen(ents[i].name);
        total += 30 + nl + ents[i].len + 46 + nl;
    }
    uint8_t *z = (uint8_t *)malloc(total);
    if (!z) return NULL;
    size_t pos = 0;
    uint16_t n_written = 0;

    for (int i = 0; i < count; i++) {
        if (!ents[i].ok) continue;
        ents[i].lfh_off = (uint32_t)pos;
        ents[i].crc = crc32_calc(ents[i].data, ents[i].len);
        uint16_t nl = (uint16_t)strlen(ents[i].name);
        uint8_t *h = z + pos;
        memset(h, 0, 30);
        w32(h + 0,  0x04034b50u);
        w16(h + 4,  20);
        w32(h + 14, ents[i].crc);
        w32(h + 18, (uint32_t)ents[i].len);
        w32(h + 22, (uint32_t)ents[i].len);
        w16(h + 26, nl);
        memcpy(h + 30, ents[i].name, nl);
        pos += 30 + nl;
        memcpy(z + pos, ents[i].data, ents[i].len);
        pos += ents[i].len;
        n_written++;
    }

    uint32_t cd_off = (uint32_t)pos;
    for (int i = 0; i < count; i++) {
        if (!ents[i].ok) continue;
        uint16_t nl = (uint16_t)strlen(ents[i].name);
        uint8_t *c = z + pos;
        memset(c, 0, 46);
        w32(c + 0,  0x02014b50u);
        w16(c + 4,  20);
        w16(c + 6,  20);
        w32(c + 16, ents[i].crc);
        w32(c + 20, (uint32_t)ents[i].len);
        w32(c + 24, (uint32_t)ents[i].len);
        w16(c + 28, nl);
        w32(c + 42, ents[i].lfh_off);
        memcpy(c + 46, ents[i].name, nl);
        pos += 46 + nl;
    }
    uint32_t cd_sz = (uint32_t)pos - cd_off;

    uint8_t *e = z + pos;
    memset(e, 0, 22);
    w32(e + 0,  0x06054b50u);
    w16(e + 8,  n_written);
    w16(e + 10, n_written);
    w32(e + 12, cd_sz);
    w32(e + 16, cd_off);
    pos += 22;

    *out_len = pos;
    return z;
}

static void send_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    while (len > 0) {
        ssize_t n = send(fd, p, len, 0);
        if (n <= 0) break;
        p += n;
        len -= (size_t)n;
    }
}

static size_t read_http_request(int fd, char *buf, size_t cap, char **body_out, size_t *body_len_out) {
    size_t got = 0;
    char *hdr_end = NULL;
    size_t content_len = 0;
    *body_out = NULL;
    *body_len_out = 0;

    while (got + 1 < cap) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        if (poll(&pfd, 1, 2000) <= 0) break;
        ssize_t n = recv(fd, buf + got, cap - 1 - got, 0);
        if (n <= 0) break;
        got += (size_t)n;
        buf[got] = '\0';
        if (!hdr_end) {
            hdr_end = strstr(buf, "\r\n\r\n");
            if (hdr_end) {
                const char *cl = buf;
                while (cl < hdr_end) {
                    if (strncasecmp(cl, "Content-Length:", 15) == 0) {
                        content_len = (size_t)strtoul(cl + 15, NULL, 10);
                        break;
                    }
                    const char *nl = strchr(cl, '\n');
                    if (!nl || nl >= hdr_end) break;
                    cl = nl + 1;
                }
            }
        }
        if (hdr_end) {
            size_t body_got = got - (size_t)((hdr_end + 4) - buf);
            if (body_got >= content_len) break;
        }
    }
    if (hdr_end) {
        *body_out = hdr_end + 4;
        *body_len_out = got - (size_t)((hdr_end + 4) - buf);
    }
    return got;
}

int main(void) {
    /* Elevate authid + caps so MAP_SELF works for system SELFs */
    pid_t me = getpid();
    uint64_t orig_auth = kernel_get_ucred_authid(me);
    uint8_t orig_caps[16], full_caps[16];
    memset(full_caps, 0xff, sizeof(full_caps));
    kernel_get_ucred_caps(me, orig_caps);
    kernel_set_ucred_authid(me, 0x4800000000010003L);
    kernel_set_ucred_caps(me, full_caps);
    init_self_pager();

    uint32_t fw_raw = kernel_get_fw_version();
    unsigned fw_maj = (fw_raw >> 24) & 0xffu;
    unsigned fw_min = (fw_raw >> 16) & 0xffu;
    char fw_str[16];
    snprintf(fw_str, sizeof(fw_str), "%x.%02x", fw_maj, fw_min);

    static const struct { const char *src; const char *rel; } TARGETS[5] = {
        { "/system_ex/common_ex/lib/Sce.Vsh.DiscordAccessor.dll.sprx", "system_ex/common_ex/lib/Sce.Vsh.DiscordAccessor.dll.sprx" },
        { "/system_ex/common_ex/lib/libmonosgen-2.0.sprx",             "system_ex/common_ex/lib/libmonosgen-2.0.sprx" },
        { "/system/vsh/app/NPXS40109/eboot.bin",                       "system/vsh/app/NPXS40109/eboot.bin" },
        { "/system_ex/app/NPXS40210/libdiscord.sprx",                  "system_ex/app/NPXS40210/libdiscord.sprx" },
        { "/system/common/lib/libSceAvcap2.sprx",                      "system/common/lib/libSceAvcap2.sprx" },
    };

    struct zip_entry ents[6];
    memset(ents, 0, sizeof(ents));
    int ok_cnt = 0;

    for (int i = 0; i < 5; i++) {
        snprintf(ents[i].name, sizeof(ents[i].name), "%s/%s", fw_str, TARGETS[i].rel);
        ents[i].data = decrypt_self_to_mem(TARGETS[i].src, &ents[i].len);
        ents[i].ok = (ents[i].data != NULL && ents[i].len > 0);
        if (ents[i].ok) ok_cnt++;
        klog_printf("[discord-dump] %s -> %s (%zu B)\n", TARGETS[i].src, ents[i].ok ? "OK" : "FAIL", ents[i].len);
    }

    snprintf(ents[5].name, sizeof(ents[5].name), "%s/rnps/NPXS40036.hbc", fw_str);
    ents[5].data = dump_npxs40036_from_shellui(&ents[5].len);
    ents[5].ok = (ents[5].data != NULL && ents[5].len > 0);
    if (ents[5].ok) ok_cnt++;
    klog_printf("[discord-dump] NPXS40036.hbc -> %s (%zu B)\n", ents[5].ok ? "OK" : "FAIL", ents[5].len);

    size_t zip_len = 0;
    uint8_t *zip_buf = build_zip(ents, 6, &zip_len);

    char zip_name[64];
    snprintf(zip_name, sizeof(zip_name), "ps5_discord_fw_%s.zip", fw_str);

    /* Save to USB0 (if mounted) and /data/ */
    int saved_usb = 0;
    if (zip_buf && zip_len > 0) {
        char path[128];
        snprintf(path, sizeof(path), "/mnt/usb0/%s", zip_name);
        FILE *f = fopen(path, "wb");
        if (f) { fwrite(zip_buf, 1, zip_len, f); fclose(f); saved_usb = 1; }

        snprintf(path, sizeof(path), "/data/%s", zip_name);
        f = fopen(path, "wb");
        if (f) { fwrite(zip_buf, 1, zip_len, f); fclose(f); }
    }

    char ip[64];
    get_local_ip(ip, sizeof(ip));
    char note[256];
    snprintf(note, sizeof(note), "Discord Dumper (%d/6): Open http://%s:%d%s",
             ok_cnt, ip, DUMP_HTTP_PORT, saved_usb ? " (also saved to USB)" : "");
    ps5_notify(note);

    /* Serve phone-friendly download + selective/custom batch UI on :8097 (auto-exit after 5 min idle or /done) */
    int sfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sfd >= 0) {
        int one = 1;
        setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons(DUMP_HTTP_PORT);
        addr.sin_addr.s_addr = INADDR_ANY;

        if (bind(sfd, (struct sockaddr *)&addr, sizeof(addr)) == 0 && listen(sfd, 4) == 0) {
            int ticks = 0, quit = 0;
            while (!quit && ticks < 600) { /* 600 * 500ms = 5 minutes idle */
                struct pollfd pfd = { .fd = sfd, .events = POLLIN, .revents = 0 };
                if (poll(&pfd, 1, 500) <= 0) { ticks++; continue; }
                ticks = 0;
                int cfd = accept(sfd, NULL, NULL);
                if (cfd < 0) continue;

                char *req = (char *)calloc(1, 16384);
                if (!req) { close(cfd); continue; }
                char *body = NULL;
                size_t body_len = 0;
                read_http_request(cfd, req, 16384, &body, &body_len);

                if (strncmp(req, "GET /download", 13) == 0 && zip_buf && zip_len > 0) {
                    char hdr[320];
                    int hl = snprintf(hdr, sizeof(hdr),
                        "HTTP/1.1 200 OK\r\n"
                        "Content-Type: application/zip\r\n"
                        "Content-Disposition: attachment; filename=\"%s\"\r\n"
                        "Content-Length: %zu\r\nConnection: close\r\n\r\n",
                        zip_name, zip_len);
                    send_all(cfd, hdr, (size_t)hl);
                    send_all(cfd, zip_buf, zip_len);
                } else if (strncmp(req, "POST /rescan", 12) == 0) {
                    free(ents[5].data);
                    ents[5].data = dump_npxs40036_from_shellui(&ents[5].len);
                    ents[5].ok = (ents[5].data != NULL && ents[5].len > 0);
                    ok_cnt = 0;
                    for (int i = 0; i < 6; i++) if (ents[i].ok) ok_cnt++;
                    free(zip_buf);
                    zip_len = 0;
                    zip_buf = build_zip(ents, 6, &zip_len);
                    if (zip_buf && zip_len > 0) {
                        char path[128];
                        snprintf(path, sizeof(path), "/mnt/usb0/%s", zip_name);
                        FILE *f = fopen(path, "wb");
                        if (f) { fwrite(zip_buf, 1, zip_len, f); fclose(f); saved_usb = 1; }
                        snprintf(path, sizeof(path), "/data/%s", zip_name);
                        f = fopen(path, "wb");
                        if (f) { fwrite(zip_buf, 1, zip_len, f); fclose(f); }
                    }
                    klog_printf("[discord-dump] rescan NPXS40036.hbc -> %s (%zu B)\n",
                                ents[5].ok ? "OK" : "FAIL", ents[5].len);
                    const char *resp = "HTTP/1.1 303 See Other\r\nLocation: /\r\nConnection: close\r\n\r\n";
                    send_all(cfd, resp, strlen(resp));
                } else if (strncmp(req, "POST /batch", 11) == 0) {
                    /* Body is newline-separated lines: "@0".."@5" for pre-dumped Discord files,
                     * or "/abs/path/on/ps5" for any custom file (auto-decrypts SELF/SPRX). */
                    struct zip_entry *bents = (struct zip_entry *)calloc(66, sizeof(struct zip_entry));
                    uint8_t *owned[66];
                    memset(owned, 0, sizeof(owned));
                    int bcnt = 0, bok = 0, bfail = 0;
                    char report[8192];
                    int rpos = snprintf(report, sizeof(report), "PS5 Dumper Batch Report (FW %s)\n", fw_str);

                    if (bents && body && body_len > 0) {
                        char *p = body;
                        while (*p && bcnt < 64) {
                            while (*p == '\r' || *p == '\n' || *p == ' ' || *p == '\t') p++;
                            if (!*p) break;
                            char *e = p;
                            while (*e && *e != '\r' && *e != '\n') e++;
                            char saved_ch = *e;
                            *e = '\0';
                            /* Trim trailing spaces */
                            char *t = e;
                            while (t > p && (t[-1] == ' ' || t[-1] == '\t')) *--t = '\0';

                            if (p[0] == '@' && p[1] >= '0' && p[1] <= '5' && p[2] == '\0') {
                                int idx = p[1] - '0';
                                if (ents[idx].ok) {
                                    bents[bcnt] = ents[idx];
                                    bok++;
                                    rpos += snprintf(report + rpos, sizeof(report) - (size_t)rpos,
                                        "OK   [discord] %s (%zu B)\n", ents[idx].name, ents[idx].len);
                                    bcnt++;
                                } else {
                                    bfail++;
                                    rpos += snprintf(report + rpos, sizeof(report) - (size_t)rpos,
                                        "FAIL [discord] %s (missing)\n", ents[idx].name);
                                }
                            } else if (p[0] == '/') {
                                /* Sanitize relative zip path (strip leading slashes, reject '..') */
                                const char *rel = p;
                                while (*rel == '/') rel++;
                                if (*rel && !strstr(rel, "..")) {
                                    size_t flen = 0;
                                    int was_self = 0;
                                    uint8_t *fdata = dump_file_or_self(p, &flen, &was_self);
                                    if (fdata && flen > 0) {
                                        snprintf(bents[bcnt].name, sizeof(bents[bcnt].name), "%s/%s", fw_str, rel);
                                        bents[bcnt].data = fdata;
                                        bents[bcnt].len = flen;
                                        bents[bcnt].ok = 1;
                                        owned[bcnt] = fdata;
                                        bok++;
                                        rpos += snprintf(report + rpos, sizeof(report) - (size_t)rpos,
                                            "OK   [%s] %s (%zu B)\n", was_self ? "self" : "raw", p, flen);
                                        klog_printf("[discord-dump] batch %s -> OK (%s, %zu B)\n",
                                                    p, was_self ? "self" : "raw", flen);
                                        bcnt++;
                                    } else {
                                        free(fdata);
                                        bfail++;
                                        rpos += snprintf(report + rpos, sizeof(report) - (size_t)rpos,
                                            "FAIL [path] %s\n", p);
                                        klog_printf("[discord-dump] batch %s -> FAIL\n", p);
                                    }
                                }
                            }
                            if (!saved_ch) break;
                            p = e + 1;
                        }
                    }

                    if (bents && bok > 0) {
                        /* Include dump_report.txt inside the zip */
                        snprintf(bents[bcnt].name, sizeof(bents[bcnt].name), "dump_report.txt");
                        bents[bcnt].data = (uint8_t *)report;
                        bents[bcnt].len = (size_t)rpos;
                        bents[bcnt].ok = 1;
                        bcnt++;

                        size_t bz_len = 0;
                        uint8_t *bz = build_zip(bents, bcnt, &bz_len);
                        if (bz && bz_len > 0) {
                            char hdr[512];
                            int hl = snprintf(hdr, sizeof(hdr),
                                "HTTP/1.1 200 OK\r\n"
                                "Content-Type: application/zip\r\n"
                                "Content-Disposition: attachment; filename=\"ps5_batch_fw_%s.zip\"\r\n"
                                "X-Dump-Ok: %d\r\nX-Dump-Fail: %d\r\n"
                                "Content-Length: %zu\r\nConnection: close\r\n\r\n",
                                fw_str, bok, bfail, bz_len);
                            send_all(cfd, hdr, (size_t)hl);
                            send_all(cfd, bz, bz_len);
                        } else {
                            const char *err = "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nZIP build failed (out of memory).";
                            send_all(cfd, err, strlen(err));
                        }
                        free(bz);
                    } else {
                        char hdr[256];
                        int hl = snprintf(hdr, sizeof(hdr),
                            "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
                            rpos);
                        send_all(cfd, hdr, (size_t)hl);
                        send_all(cfd, report, (size_t)rpos);
                    }
                    for (int i = 0; i < 66; i++) free(owned[i]);
                    free(bents);
                } else if (strncmp(req, "GET /done", 9) == 0) {
                    const char *ok_resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\nServer stopped.";
                    send_all(cfd, ok_resp, strlen(ok_resp));
                    quit = 1;
                } else {
                    char *html = (char *)malloc(12288);
                    if (html) {
                        int p = snprintf(html, 12288,
                            "<!doctype html><html><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
                            "<title>PS5 FW Dumper</title><style>"
                            "body{margin:0;padding:20px;background:#1e1f22;color:#dbdee1;font-family:-apple-system,sans-serif}"
                            ".card{max-width:520px;margin:0 auto;background:#2b2d31;border-radius:12px;padding:20px}"
                            "h1{margin:0 0 6px;color:#fff;font-size:20px}h2{margin:18px 0 8px;color:#fff;font-size:15px}"
                            ".sub{color:#949ba4;font-size:13px;margin-bottom:12px}"
                            ".row{display:flex;align-items:center;justify-content:space-between;padding:7px 0;border-bottom:1px solid #383a40;font-size:13px;gap:8px}"
                            ".row label{display:flex;align-items:center;gap:8px;cursor:pointer;word-break:break-all}"
                            ".ok{color:#23a55a;font-weight:700;white-space:nowrap}.fail{color:#f23f43;font-weight:700;white-space:nowrap}"
                            ".btn{display:block;width:100%%;box-sizing:border-box;text-align:center;margin-top:12px;padding:12px;border-radius:8px;background:#5865f2;color:#fff;text-decoration:none;font-weight:700;border:0;font-size:14px;cursor:pointer}"
                            ".btn:disabled{opacity:.5;cursor:wait}.sec{background:#383a40}.stop{background:#4e5058}"
                            "textarea{width:100%%;box-sizing:border-box;min-height:92px;background:#1e1f22;color:#dbdee1;border:1px solid #383a40;border-radius:8px;padding:10px;font-family:monospace;font-size:12px;resize:vertical}"
                            ".st{margin-top:10px;font-size:12px;color:#949ba4;white-space:pre-wrap}"
                            ".sel{display:flex;gap:10px;margin-bottom:6px;font-size:12px}.sel a{color:#00a8fc;text-decoration:none;cursor:pointer}"
                            "</style></head><body><div class=card>"
                            "<h1>PS5 FW %s Dumper</h1><div class=sub>Discord files: %d / 6 ready (%.1f MB)%s</div>"
                            "<a class=btn href='/download'>Download All Discord Files (%s)</a>"
                            "<h2>Select Specific Discord Files</h2>"
                            "<div class=sel><a onclick='setAll(true)'>Select all</a><a onclick='setAll(false)'>Select none</a></div>",
                            fw_str, ok_cnt, zip_len / 1048576.0, saved_usb ? " · saved to USB" : "", zip_name);
                        for (int i = 0; i < 6 && p < 12288 - 1024; i++) {
                            const char *bn = strrchr(ents[i].name, '/');
                            p += snprintf(html + p, (size_t)(12288 - p),
                                "<div class=row><label><input type=checkbox class=df value='@%d'%s><span>%s</span></label>"
                                "<span class=%s>%s (%.1f MB)</span></div>",
                                i, ents[i].ok ? " checked" : " disabled",
                                bn ? bn + 1 : ents[i].name, ents[i].ok ? "ok" : "fail",
                                ents[i].ok ? "OK" : "MISSING", ents[i].len / 1048576.0);
                        }
                        p += snprintf(html + p, (size_t)(12288 - p),
                            "<form method=POST action='/rescan' style='margin:0'><button class='btn sec' type=submit>Re-scan NPXS40036.hbc</button></form>"
                            "<h2>Custom PS5 Paths (Batch)</h2>"
                            "<div class=sub>One absolute PS5 path per line. SELFs/SPRXs are auto-decrypted; other files are copied raw.</div>"
                            "<textarea id=paths placeholder='/system/common/lib/libSceAvCapture.sprx\n/data/discord-ng/discord-ng.log'></textarea>"
                            "<button id=go class=btn onclick='runBatch()'>Download Selected / Custom Batch ZIP</button>"
                            "<div id=st class=st></div>"
                            "<a class='btn stop' href='/done'>Stop Dumper</a>"
                            "<div class=sub style='margin-top:12px'>DM dumps privately — do not post Sony binaries publicly.</div>"
                            "</div><script>"
                            "function setAll(v){document.querySelectorAll('.df:not(:disabled)').forEach(c=>c.checked=v);}"
                            "async function runBatch(){"
                            "var lines=[];"
                            "document.querySelectorAll('.df:checked').forEach(c=>lines.push(c.value));"
                            "var raw=document.getElementById('paths').value.split(/\\r?\\n/).map(s=>s.trim()).filter(Boolean);"
                            "lines=lines.concat(raw);"
                            "var st=document.getElementById('st'),btn=document.getElementById('go');"
                            "if(!lines.length){st.textContent='Select at least one file or enter a path.';return;}"
                            "btn.disabled=true;st.textContent='Dumping '+lines.length+' item(s) on PS5...';"
                            "try{"
                            "var r=await fetch('/batch',{method:'POST',headers:{'Content-Type':'text/plain'},body:lines.join('\\n')});"
                            "if(!r.ok){st.textContent=await r.text();return;}"
                            "var ok=r.headers.get('X-Dump-Ok')||'?',fl=r.headers.get('X-Dump-Fail')||'0';"
                            "var blob=await r.blob();"
                            "var a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download='ps5_batch_fw_%s.zip';a.click();"
                            "st.textContent='Done: '+ok+' OK, '+fl+' failed ('+(blob.size/1048576).toFixed(2)+' MB). See dump_report.txt inside the zip.';"
                            "}catch(e){st.textContent='Error: '+e;}finally{btn.disabled=false;}}"
                            "</script></body></html>", fw_str);
                        char hdr[256];
                        int hl = snprintf(hdr, sizeof(hdr),
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n", p);
                        send_all(cfd, hdr, (size_t)hl);
                        send_all(cfd, html, (size_t)p);
                        free(html);
                    }
                }
                free(req);
                close(cfd);
            }
        }
        close(sfd);
    }

    free(zip_buf);
    for (int i = 0; i < 6; i++) free(ents[i].data);
    kernel_set_ucred_authid(me, orig_auth);
    kernel_set_ucred_caps(me, orig_caps);
    return 0;
}
