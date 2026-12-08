/* Dynamic on-console Hermes HBC v89 patcher for NPXS40036 (rnps-action-cards).
 *
 * Firmware- and CDN-revision-independent: locates MoreRender, More module factory,
 * and VoiceChatButtons useMemo purely from string references and bytecode patterns,
 * injects __dngVcInit(allEnvSlots, useChannelIdx) + __dngVcButtons(buttons, channelType),
 * rebuilds the HBC v89 sections/headers/offsets, and recomputes the footer SHA-1.
 */
#include "hbc_patch.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Minimal self-contained SHA-1 (RFC 3174) for HBC footer digest */
static inline uint32_t rol32(uint32_t x, unsigned n) { return (x << n) | (x >> (32u - n)); }

static void sha1_block(uint32_t h[5], const uint8_t blk[64]) {
    uint32_t w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)blk[4*i] << 24) | ((uint32_t)blk[4*i+1] << 16) |
               ((uint32_t)blk[4*i+2] << 8) | (uint32_t)blk[4*i+3];
    }
    for (int i = 16; i < 80; i++) w[i] = rol32(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);
    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20)      { f = (b & c) | ((~b) & d);           k = 0x5A827999u; }
        else if (i < 40) { f = b ^ c ^ d;                      k = 0x6ED9EBA1u; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d);    k = 0x8F1BBCDCu; }
        else             { f = b ^ c ^ d;                      k = 0xCA62C1D6u; }
        uint32_t t = rol32(a, 5) + f + e + k + w[i];
        e = d; d = c; c = rol32(b, 30); b = a; a = t;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
}

static void hbc_sha1(const uint8_t *data, size_t len, uint8_t out[20]) {
    uint32_t h[5] = { 0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u };
    size_t i = 0;
    for (; i + 64 <= len; i += 64) sha1_block(h, data + i);
    uint8_t tail[128];
    memset(tail, 0, sizeof(tail));
    size_t rem = len - i;
    if (rem) memcpy(tail, data + i, rem);
    tail[rem] = 0x80;
    size_t tlen = (rem < 56) ? 64 : 128;
    uint64_t bits = (uint64_t)len * 8ULL;
    for (int k = 0; k < 8; k++) tail[tlen - 1 - k] = (uint8_t)(bits >> (8 * k));
    sha1_block(h, tail);
    if (tlen == 128) sha1_block(h, tail + 64);
    for (int k = 0; k < 5; k++) {
        out[4*k+0] = (uint8_t)(h[k] >> 24);
        out[4*k+1] = (uint8_t)(h[k] >> 16);
        out[4*k+2] = (uint8_t)(h[k] >> 8);
        out[4*k+3] = (uint8_t)(h[k]);
    }
}

#define HBC_MAGIC_U64 0x1F1903C103BC1FC6ULL
#define HBC_VER_89    89u

/* Hermes 0.11 / HBC v89 opcode sizes and string-operand metadata (from BytecodeList.def) */
static const uint8_t OP_SIZE[192] = {
    1,10,14,2,3,8,10,4,3,9,3,3,3,3,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,4,
    4,4,4,4,4,3,3,4,4,3,4,5,4,5,4,5,2,2,2,5,5,6,8,6,8,6,8,6,8,4,5,7,
    5,7,4,7,5,5,7,4,4,4,6,5,6,4,4,4,5,5,6,7,7,7,7,4,7,3,2,2,3,2,3,1,
    1,3,5,7,5,7,5,7,4,4,3,6,3,6,10,4,6,4,6,2,2,2,2,2,2,3,2,3,3,3,3,4,
    3,2,14,18,1,3,1,5,7,3,4,3,2,5,3,6,3,6,3,6,2,5,4,7,4,7,4,7,4,7,4,7,
    4,7,4,7,4,7,4,7,4,7,4,7,4,7,4,7,4,7,4,7,4,7,4,7,4,7,4,7,4,7,0,0
};
static const uint8_t STR_OFF[192] = {
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,4,4,4,4,4,4,4,4,4,3,3,3,
    3,3,0,0,0,3,3,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,2,2,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,2,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
};
static const uint8_t STR_SZ[192] = {
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,4,1,2,4,2,4,2,4,2,4,1,2,4,
    2,4,0,0,0,2,4,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,2,4,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,4,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
};

enum {
    OP_NEW_ARRAY              = 7,
    OP_MOV                    = 8,
    OP_GET_ENVIRONMENT        = 41,
    OP_LOAD_FROM_ENVIRONMENT  = 46,
    OP_GET_GLOBAL_OBJECT      = 48,
    OP_GET_BY_ID_SHORT        = 52,
    OP_GET_BY_ID              = 53,
    OP_GET_BY_ID_LONG         = 54,
    OP_PUT_OWN_BY_INDEX       = 66,
    OP_GET_BY_VAL             = 71,
    OP_CALL1                  = 79,
    OP_CALL3                  = 82,
    OP_RET                    = 90,
    OP_CREATE_CLOSURE         = 98,
    OP_CREATE_CLOSURE_LONG    = 99,
    OP_LOAD_PARAM             = 106,
    OP_LOAD_CONST_UINT8       = 108,
    OP_LOAD_CONST_STRING      = 113,
    OP_LOAD_CONST_STRING_LONG = 114,
    OP_LOAD_CONST_UNDEFINED   = 116,
    OP_LOAD_CONST_NULL        = 117,
    OP_SWITCH_IMM             = 131,
    OP_JMP_FALSE              = 144,
    OP_JMP_FALSE_LONG         = 145,
};

static inline uint16_t r16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}
static inline uint32_t r32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline uint64_t r64(const uint8_t *p) {
    return (uint64_t)r32(p) | ((uint64_t)r32(p + 4) << 32);
}
static inline void w16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
}
static inline void w32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}
static inline uint32_t align4(uint32_t x) { return (x + 3u) & ~3u; }

struct hbc_hdr {
    uint32_t version, fileLength, globalCodeIndex, functionCount;
    uint32_t stringKindCount, identifierCount, stringCount, overflowStringCount;
    uint32_t stringStorageSize, bigIntCount, bigIntStorageSize;
    uint32_t regExpCount, regExpStorageSize, arrayBufferSize;
    uint32_t objKeyBufferSize, objValueBufferSize, segmentID;
    uint32_t cjsModuleCount, functionSourceCount, debugInfoOffset;
};

struct hbc_sect {
    uint32_t funcHeaders, stringKinds, identHashes, stringTable;
    uint32_t overflowStrings, stringStorage, arrayBuffer, objKeyBuffer;
    uint32_t objValueBuffer, bigIntTable, bigIntStorage, regExpTable;
    uint32_t regExpStorage, cjsModules, functionSources, end;
};

struct hbc_fn {
    uint32_t offset, size, infoOffset, frameSize, envSize, largeHeaderAt;
    uint8_t  overflowed;
};

static int parse_hbc_header(const uint8_t *b, size_t len, struct hbc_hdr *h, struct hbc_sect *s) {
    if (len < 128 + 20) return -1;
    if (r64(b) != HBC_MAGIC_U64) return -1;
    h->version = r32(b + 8);
    if (h->version != HBC_VER_89) return -1;

    const uint8_t *p = b + 32;
    h->fileLength          = r32(p +  0);
    h->globalCodeIndex     = r32(p +  4);
    h->functionCount       = r32(p +  8);
    h->stringKindCount     = r32(p + 12);
    h->identifierCount     = r32(p + 16);
    h->stringCount         = r32(p + 20);
    h->overflowStringCount = r32(p + 24);
    h->stringStorageSize   = r32(p + 28);
    h->bigIntCount         = r32(p + 32);
    h->bigIntStorageSize   = r32(p + 36);
    h->regExpCount         = r32(p + 40);
    h->regExpStorageSize   = r32(p + 44);
    h->arrayBufferSize     = r32(p + 48);
    h->objKeyBufferSize    = r32(p + 52);
    h->objValueBufferSize  = r32(p + 56);
    h->segmentID           = r32(p + 60);
    h->cjsModuleCount      = r32(p + 64);
    h->functionSourceCount = r32(p + 68);
    h->debugInfoOffset     = r32(p + 72);

    if (h->fileLength < 148 || h->fileLength > len) return -1;

    uint32_t pos = 128;
    #define SECT(field, sz) do { pos = align4(pos); s->field = pos; pos += (sz); } while (0)
    SECT(funcHeaders,     h->functionCount * 16u);
    SECT(stringKinds,     h->stringKindCount * 4u);
    SECT(identHashes,     h->identifierCount * 4u);
    SECT(stringTable,     h->stringCount * 4u);
    SECT(overflowStrings, h->overflowStringCount * 8u);
    SECT(stringStorage,   h->stringStorageSize);
    SECT(arrayBuffer,     h->arrayBufferSize);
    SECT(objKeyBuffer,    h->objKeyBufferSize);
    SECT(objValueBuffer,  h->objValueBufferSize);
    SECT(bigIntTable,     h->bigIntCount * 8u);
    SECT(bigIntStorage,   h->bigIntStorageSize);
    SECT(regExpTable,     h->regExpCount * 8u);
    SECT(regExpStorage,   h->regExpStorageSize);
    SECT(cjsModules,      h->cjsModuleCount * 8u);
    SECT(functionSources, h->functionSourceCount * 8u);
    #undef SECT
    s->end = pos;
    if (s->end + 20u > h->fileLength) return -1;
    return 0;
}

static int find_ascii_string_id(const uint8_t *b, const struct hbc_hdr *h,
                                const struct hbc_sect *s, const char *needle) {
    size_t nlen = strlen(needle);
    for (uint32_t i = 0; i < h->stringCount; i++) {
        uint32_t w = r32(b + s->stringTable + 4u * i);
        if (w & 1u) continue; /* UTF-16 */
        uint32_t off = (w >> 1) & 0x7fffffu;
        uint32_t len = w >> 24;
        if (len == 255u) {
            uint32_t oe = s->overflowStrings + 8u * off;
            off = r32(b + oe);
            len = r32(b + oe + 4u);
        }
        if (len == nlen && s->stringStorage + off + len <= h->fileLength) {
            if (memcmp(b + s->stringStorage + off, needle, nlen) == 0)
                return (int)i;
        }
    }
    return -1;
}

static void read_fn_hdr(const uint8_t *b, const struct hbc_sect *s, uint32_t fid, struct hbc_fn *f) {
    const uint8_t *p = b + s->funcHeaders + 16u * fid;
    uint32_t w0 = r32(p + 0), w1 = r32(p + 4), w2 = r32(p + 8), w3 = r32(p + 12);
    f->overflowed = (uint8_t)((w3 >> 29) & 1u);
    if (f->overflowed) {
        uint32_t L = ((w2 & 0x1ffffffu) << 16) | (w0 & 0xffffu);
        f->largeHeaderAt = L;
        f->offset     = r32(b + L + 0);
        f->size       = r32(b + L + 8);
        f->infoOffset = r32(b + L + 16);
        f->frameSize  = r32(b + L + 20);
        f->envSize    = r32(b + L + 24);
    } else {
        f->largeHeaderAt = 0;
        f->offset     = w0 & 0x1ffffffu;
        f->size       = w1 & 0x7fffu;
        f->infoOffset = w2 & 0x1ffffffu;
        f->frameSize  = w2 >> 25;
        f->envSize    = w3 & 0xffu;
    }
}

static uint32_t insn_str_id(const uint8_t *ip, uint8_t op) {
    uint8_t off = STR_OFF[op], sz = STR_SZ[op];
    if (sz == 1) return ip[off];
    if (sz == 2) return r16(ip + off);
    if (sz == 4) return r32(ip + off);
    return 0xffffffffu;
}

static size_t enc_load_const_str(uint8_t *dst, uint8_t reg, uint32_t str_id) {
    if (str_id <= 0xffffu) {
        dst[0] = OP_LOAD_CONST_STRING;
        dst[1] = reg;
        w16(dst + 2, (uint16_t)str_id);
        return 4;
    } else {
        dst[0] = OP_LOAD_CONST_STRING_LONG;
        dst[1] = reg;
        w32(dst + 2, str_id);
        return 6;
    }
}

/* Verify no jump instruction in [0, insIp) jumps past insIp (safe insertion check). */
static int check_no_jump_past(const uint8_t *code, uint32_t size, uint32_t ins_ip) {
    uint32_t p = 0, data_start = size;
    while (p < data_start) {
        uint8_t op = code[p];
        if (op >= 190 || OP_SIZE[op] == 0) return 0;
        uint32_t sz = OP_SIZE[op];
        if (p + sz > data_start) return 0;
        if (op == OP_SWITCH_IMM) {
            uint32_t tbl = align4(p + r32(code + p + 2));
            if (tbl < data_start) data_start = tbl;
            int32_t def_t = (int32_t)p + (int32_t)r32(code + p + 6);
            if (p < ins_ip && def_t > (int32_t)ins_ip) return 0;
        } else if (op >= 139 && op <= 189) {
            /* All Hermes conditional/unconditional jump opcodes are 139..189:
             * even/odd pairs (short Addr8 vs Long Addr32); 139=Jmp, 140=JmpLong, etc. */
            int32_t rel = (sz == 2 || sz == 3 || sz == 4)
                          ? (int32_t)(int8_t)code[p + 1]
                          : (int32_t)r32(code + p + 1);
            int32_t tgt = (int32_t)p + rel;
            if (p < ins_ip && tgt > (int32_t)ins_ip) return 0;
            if (p >= ins_ip && tgt < (int32_t)ins_ip) return 0;
        }
        p += sz;
    }
    return p == data_start;
}

/* Hermes builds a callee's frame in the caller's top registers (the outgoing call
 * area). Call1..Call4 copy their operands there, so hook scratch registers must sit
 * below it. Variable-argument calls instead expect arguments the compiler already
 * placed relative to the frame top, so their functions cannot grow the frame. */
#define HOOK_SCRATCH_REGS 5u
#define HOOK_CALL_AREA    16u   /* > Hermes frame-header slots + this + 4 args */

static int has_vararg_call(const uint8_t *code, uint32_t size) {
    uint32_t p = 0, data_start = size;
    while (p < data_start) {
        uint8_t op = code[p];
        if (op >= 190 || OP_SIZE[op] == 0) return 1;
        if (op == OP_SWITCH_IMM) {
            uint32_t tbl = align4(p + r32(code + p + 2));
            if (tbl < data_start) data_start = tbl;
        }
        switch (op) {
        case 77: /* Call */ case 78: /* Construct */ case 80: /* CallDirect */
        case 84: /* CallLong */ case 85: /* ConstructLong */ case 86: /* CallDirectLongIndex */
        case 87: /* CallBuiltin */ case 88: /* CallBuiltinLong */
            return 1;
        default:
            break;
        }
        p += OP_SIZE[op];
    }
    return 0;
}

struct func_patch {
    uint32_t fid;
    uint8_t *body;
    uint32_t size;
    uint32_t frame;   /* new frameSize (scratch registers + call area past the original) */
};

static uint8_t *rebuild_hbc(const uint8_t *src, const struct hbc_hdr *H, const struct hbc_sect *S,
                            const char *const *adds, int n_adds,
                            const struct func_patch *fps, int n_fps,
                            size_t *out_len) {
    uint32_t oldSEnd = S->end;
    uint32_t tailLen = H->fileLength - 20u - oldSEnd;

    /* Compute new string sections */
    uint32_t newStringCount = H->stringCount + (uint32_t)n_adds;
    uint32_t newKindCount   = H->stringKindCount + (n_adds > 0 ? 1u : 0u);
    uint32_t addStorage     = 0;
    for (int i = 0; i < n_adds; i++) addStorage += (uint32_t)strlen(adds[i]);
    uint32_t newStorageSize = H->stringStorageSize + addStorage;
    if (newStorageSize >= (1u << 23)) return NULL;

    /* Lay out middle sections with 4-byte alignment */
    struct { const uint8_t *src; uint32_t src_sz; uint32_t new_sz; uint32_t at; } sec[15] = {
        { src + S->funcHeaders,     H->functionCount * 16u,      H->functionCount * 16u,      0 },
        { src + S->stringKinds,     H->stringKindCount * 4u,     newKindCount * 4u,           0 },
        { src + S->identHashes,     H->identifierCount * 4u,     H->identifierCount * 4u,     0 },
        { src + S->stringTable,     H->stringCount * 4u,         newStringCount * 4u,         0 },
        { src + S->overflowStrings, H->overflowStringCount * 8u, H->overflowStringCount * 8u, 0 },
        { src + S->stringStorage,   H->stringStorageSize,        newStorageSize,              0 },
        { src + S->arrayBuffer,     H->arrayBufferSize,          H->arrayBufferSize,          0 },
        { src + S->objKeyBuffer,    H->objKeyBufferSize,         H->objKeyBufferSize,         0 },
        { src + S->objValueBuffer,  H->objValueBufferSize,       H->objValueBufferSize,       0 },
        { src + S->bigIntTable,     H->bigIntCount * 8u,         H->bigIntCount * 8u,         0 },
        { src + S->bigIntStorage,   H->bigIntStorageSize,        H->bigIntStorageSize,        0 },
        { src + S->regExpTable,     H->regExpCount * 8u,         H->regExpCount * 8u,         0 },
        { src + S->regExpStorage,   H->regExpStorageSize,        H->regExpStorageSize,        0 },
        { src + S->cjsModules,      H->cjsModuleCount * 8u,      H->cjsModuleCount * 8u,      0 },
        { src + S->functionSources, H->functionSourceCount * 8u, H->functionSourceCount * 8u, 0 },
    };

    uint32_t pos = 128u;
    for (int i = 0; i < 15; i++) {
        pos = align4(pos);
        sec[i].at = pos;
        pos += sec[i].new_sz;
    }
    uint32_t newSEnd = align4(pos);
    uint32_t shift   = newSEnd - oldSEnd;
    if (shift & 3u) return NULL;

    /* Compute appended patched body offsets */
    uint32_t fp_off[4] = {0};
    uint32_t cur = newSEnd + tailLen;
    for (int i = 0; i < n_fps; i++) {
        cur = align4(cur);
        fp_off[i] = cur;
        cur += fps[i].size;
    }
    uint32_t newFileLen = cur + 20u;

    uint8_t *out = (uint8_t *)calloc(1, newFileLen);
    if (!out) return NULL;

    /* Header */
    memcpy(out, src, 128u);
    w32(out + 32,  newFileLen);
    w32(out + 44,  newKindCount);
    w32(out + 52,  newStringCount);
    w32(out + 60,  newStorageSize);
    w32(out + 104, H->debugInfoOffset + shift);

    /* Copy middle sections */
    for (int i = 0; i < 15; i++) {
        if (sec[i].src_sz) memcpy(out + sec[i].at, sec[i].src, sec[i].src_sz);
    }

    /* Append new string entries */
    if (n_adds > 0) {
        w32(out + sec[1].at + H->stringKindCount * 4u, (uint32_t)n_adds);
        uint32_t soff = H->stringStorageSize;
        for (int i = 0; i < n_adds; i++) {
            uint32_t slen = (uint32_t)strlen(adds[i]);
            uint32_t w = (soff << 1) | (slen << 24);
            w32(out + sec[3].at + (H->stringCount + (uint32_t)i) * 4u, w);
            memcpy(out + sec[5].at + soff, adds[i], slen);
            soff += slen;
        }
    }

    /* Copy tail */
    memcpy(out + newSEnd, src + oldSEnd, tailLen);

    /* Append patched function bodies */
    for (int i = 0; i < n_fps; i++) {
        memcpy(out + fp_off[i], fps[i].body, fps[i].size);
    }

    /* Update all function headers + large headers in tail */
    uint8_t *fh = out + sec[0].at;
    for (uint32_t fid = 0; fid < H->functionCount; fid++) {
        struct hbc_fn f;
        read_fn_hdr(src, S, fid, &f);
        uint8_t *p = fh + 16u * fid;
        uint32_t w0 = r32(p + 0), w1 = r32(p + 4), w2 = r32(p + 8);

        int match_fp = -1;
        for (int k = 0; k < n_fps; k++) {
            if (fps[k].fid == fid) { match_fp = k; break; }
        }
        if (match_fp >= 0) {
            if (f.overflowed || fps[match_fp].size > 0x7fffu || fps[match_fp].frame > 0x7fu) {
                free(out);
                return NULL;
            }
            w0 = (w0 & ~0x1ffffffu) | (fp_off[match_fp] & 0x1ffffffu);
            w1 = (w1 & ~0x7fffu)    | (fps[match_fp].size & 0x7fffu);
            w2 = (fps[match_fp].frame << 25) | ((f.infoOffset + shift) & 0x1ffffffu);
        } else if (f.overflowed) {
            uint32_t nL = f.largeHeaderAt + shift;
            w0 = (w0 & 0xffff0000u) | (nL & 0xffffu);
            w2 = (w2 & 0xfe000000u) | ((nL >> 16) & 0x1ffffffu);
            uint32_t t = f.largeHeaderAt - oldSEnd;
            w32(out + newSEnd + t +  0, r32(out + newSEnd + t +  0) + shift);
            w32(out + newSEnd + t + 16, r32(out + newSEnd + t + 16) + shift);
        } else {
            w0 = (w0 & ~0x1ffffffu) | ((f.offset + shift) & 0x1ffffffu);
            w2 = (w2 & ~0x1ffffffu) | ((f.infoOffset + shift) & 0x1ffffffu);
        }
        w32(p + 0, w0);
        w32(p + 4, w1);
        w32(p + 8, w2);
    }

    /* Recompute 20-byte SHA-1 footer */
    hbc_sha1(out, newFileLen - 20u, out + newFileLen - 20u);
    *out_len = newFileLen;
    return out;
}

int hbc_patch_voice_chat(const uint8_t *src, size_t src_len,
                         uint8_t **out_buf, size_t *out_len,
                         char *err_buf, size_t err_cap) {
    *out_buf = NULL;
    *out_len = 0;
    if (err_buf && err_cap) err_buf[0] = '\0';

    struct hbc_hdr H;
    struct hbc_sect S;
    if (parse_hbc_header(src, src_len, &H, &S) != 0) {
        if (err_buf) snprintf(err_buf, err_cap, "invalid HBC v89 header");
        return -1;
    }

    /* Quick check: is this NPXS40036 (rnps-action-cards)? */
    int id_rtc  = find_ascii_string_id(src, &H, &S, "RealTimeCommunicationCard");
    int id_exit = find_ascii_string_id(src, &H, &S, "exit-party-cta-button");
    int id_opt  = find_ascii_string_id(src, &H, &S, "option-cta-button");
    if (id_rtc < 0 || id_exit < 0 || id_opt < 0) {
        return 0; /* Valid HBC, just not NPXS40036 */
    }

    /* Resolve required anchor string IDs */
    int id_isAudioVis = find_ascii_string_id(src, &H, &S, "isAudioBalanceMenuVisible");
    int id_chanId     = find_ascii_string_id(src, &H, &S, "channelId");
    int id_chanType   = find_ascii_string_id(src, &H, &S, "channelType");
    int id_chanActive = find_ascii_string_id(src, &H, &S, "isChannelActive");
    int id_toggleMute = find_ascii_string_id(src, &H, &S, "toggleChannelMute");
    int id_audioBal   = find_ascii_string_id(src, &H, &S, "audio-balance");
    int id_muteChan   = find_ascii_string_id(src, &H, &S, "mute-channel");
    int id_more       = find_ascii_string_id(src, &H, &S, "more");
    int id_map        = find_ascii_string_id(src, &H, &S, "map");

    if (id_isAudioVis < 0 || id_chanId < 0 || id_chanType < 0 || id_chanActive < 0 ||
        id_toggleMute < 0 || id_audioBal < 0 || id_muteChan < 0 || id_more < 0 || id_map < 0) {
        if (err_buf) snprintf(err_buf, err_cap, "missing anchor strings in NPXS40036");
        return -1;
    }

    /* Pass 1: find fidMoreRender + useChannelSlot, and fidButtons + btnIp + btnObjReg */
    int fid_more_render = -1, use_ch_slot = -1;
    int fid_buttons = -1;
    uint32_t btn_ip = 0;
    uint8_t btn_obj_reg = 0;

    for (uint32_t fid = 0; fid < H.functionCount; fid++) {
        struct hbc_fn f;
        read_fn_hdr(src, &S, fid, &f);
        if (f.size < 60 || f.offset + f.size > H.fileLength) continue;
        const uint8_t *code = src + f.offset;
        uint32_t p = 0, data_start = f.size;

        unsigned mask_mr = 0, mask_btn = 0;
        uint32_t last_map_ip = 0;
        uint8_t  last_map_obj = 0;
        int      has_map = 0;

        /* Track last 4 instructions for useChannelSlot extraction */
        uint8_t prev_op[4] = {0};
        uint8_t prev_b3[4] = {0}; /* LoadFromEnvironment slot byte */
        int found_ch_slot = -1;

        while (p < data_start) {
            uint8_t op = code[p];
            if (op >= 190 || OP_SIZE[op] == 0) break;
            uint32_t sz = OP_SIZE[op];
            if (p + sz > data_start) break;
            if (op == OP_SWITCH_IMM) {
                uint32_t tbl = align4(p + r32(code + p + 2));
                if (tbl < data_start) data_start = tbl;
            }
            if (STR_SZ[op]) {
                uint32_t sid = insn_str_id(code + p, op);
                if (sid == (uint32_t)id_isAudioVis) { mask_mr |= 1u; mask_btn |= 1u; }
                if (sid == (uint32_t)id_chanId) {
                    mask_mr |= 2u;
                    /* Expect: LoadFromEnvironment -> GetByIdShort("default") -> Call1 -> GetById*("channelId") */
                    if (found_ch_slot < 0) {
                        for (int k = 1; k <= 3; k++) {
                            if (prev_op[k] == OP_LOAD_FROM_ENVIRONMENT) {
                                found_ch_slot = (int)prev_b3[k];
                                break;
                            }
                        }
                    }
                }
                if (sid == (uint32_t)id_chanType)   mask_mr |= 4u;
                if (sid == (uint32_t)id_chanActive) mask_mr |= 8u;
                if (sid == (uint32_t)id_toggleMute) mask_mr |= 16u;
                if (sid == (uint32_t)id_audioBal)   mask_btn |= 2u;
                if (sid == (uint32_t)id_muteChan)   mask_btn |= 4u;
                if (sid == (uint32_t)id_more)       mask_btn |= 8u;
                if (sid == (uint32_t)id_map &&
                    (op == OP_GET_BY_ID_SHORT || op == OP_GET_BY_ID || op == OP_GET_BY_ID_LONG)) {
                    mask_btn |= 16u;
                    last_map_ip = p;
                    last_map_obj = code[p + 2];
                    has_map = 1;
                }
            }
            for (int k = 3; k > 0; k--) { prev_op[k] = prev_op[k - 1]; prev_b3[k] = prev_b3[k - 1]; }
            prev_op[0] = op;
            prev_b3[0] = (op == OP_LOAD_FROM_ENVIRONMENT) ? code[p + 3] : 0;
            p += sz;
        }

        if (mask_mr == 31u && found_ch_slot >= 0) {
            if (fid_more_render >= 0) {
                if (err_buf) snprintf(err_buf, err_cap, "ambiguous MoreRender (%d, %u)", fid_more_render, fid);
                return -1;
            }
            fid_more_render = (int)fid;
            use_ch_slot = found_ch_slot;
        }
        if (mask_btn == 31u && has_map) {
            if (fid_buttons >= 0) {
                if (err_buf) snprintf(err_buf, err_cap, "ambiguous VoiceChatButtons (%d, %u)", fid_buttons, fid);
                return -1;
            }
            fid_buttons = (int)fid;
            btn_ip = last_map_ip;
            btn_obj_reg = last_map_obj;
        }
    }

    if (fid_more_render < 0 || use_ch_slot < 0 || fid_buttons < 0) {
        if (err_buf) snprintf(err_buf, err_cap, "targets not found (mr=%d slot=%d btn=%d)",
                              fid_more_render, use_ch_slot, fid_buttons);
        return -1;
    }

    /* Pass 2: find fidMore (module factory containing CreateClosure -> fid_more_render) */
    int fid_more = -1;
    uint32_t more_ip = 0;
    uint8_t more_env_reg = 0;

    for (uint32_t fid = 0; fid < H.functionCount; fid++) {
        struct hbc_fn f;
        read_fn_hdr(src, &S, fid, &f);
        if (f.size < 20 || f.offset + f.size > H.fileLength) continue;
        const uint8_t *code = src + f.offset;
        uint32_t p = 0, data_start = f.size;
        while (p < data_start) {
            uint8_t op = code[p];
            if (op >= 190 || OP_SIZE[op] == 0) break;
            uint32_t sz = OP_SIZE[op];
            if (p + sz > data_start) break;
            if (op == OP_SWITCH_IMM) {
                uint32_t tbl = align4(p + r32(code + p + 2));
                if (tbl < data_start) data_start = tbl;
            }
            if (op == OP_CREATE_CLOSURE || op == OP_CREATE_CLOSURE_LONG) {
                uint32_t cfid = (op == OP_CREATE_CLOSURE) ? r16(code + p + 3) : r32(code + p + 3);
                if (cfid == (uint32_t)fid_more_render) {
                    if (fid_more >= 0) {
                        if (err_buf) snprintf(err_buf, err_cap, "ambiguous More factory (%d, %u)", fid_more, fid);
                        return -1;
                    }
                    fid_more = (int)fid;
                    more_ip = p;
                    more_env_reg = code[p + 2];
                }
            }
            p += sz;
        }
    }

    if (fid_more < 0) {
        if (err_buf) snprintf(err_buf, err_cap, "More factory not found for F%d", fid_more_render);
        return -1;
    }

    struct hbc_fn fn_more, fn_btn;
    read_fn_hdr(src, &S, (uint32_t)fid_more, &fn_more);
    read_fn_hdr(src, &S, (uint32_t)fid_buttons, &fn_btn);

    if (fn_more.overflowed || fn_btn.overflowed ||
        fn_more.frameSize < 10 || fn_btn.frameSize < 10 ||
        fn_more.envSize == 0 || fn_more.envSize > 250 ||
        (uint32_t)use_ch_slot >= fn_more.envSize) {
        if (err_buf) snprintf(err_buf, err_cap, "unexpected frame/env (more=%u/%u btn=%u/%u slot=%d)",
                              fn_more.frameSize, fn_more.envSize, fn_btn.frameSize, fn_btn.envSize, use_ch_slot);
        return -1;
    }

    if (!check_no_jump_past(src + fn_more.offset, fn_more.size, more_ip) ||
        !check_no_jump_past(src + fn_btn.offset, fn_btn.size, btn_ip)) {
        if (err_buf) snprintf(err_buf, err_cap, "jump crosses hook insertion point");
        return -1;
    }

    /* Build Hook 1 (More factory): copy all envSize slots into rArr and call __dngVcInit(rArr, use_ch_slot) */
    uint32_t str_init_id = H.stringCount;
    uint32_t str_btn_id  = H.stringCount + 1u;

    /* Scratch registers are new ones past the original frame, with a fresh call area
     * above them. Using the old top 5 registers put them inside the outgoing call area:
     * on 13.20 our Call3 overwrote its own callee ("TypeError: 0 is not a function" at
     * F40757 ip 838), the More module threw, and the Voice Chat panel rendered blank. */
    const uint32_t grow = HOOK_SCRATCH_REGS + HOOK_CALL_AREA;
    if (fn_more.frameSize + grow > 0x7fu || fn_btn.frameSize + grow > 0x7fu) {
        if (err_buf) snprintf(err_buf, err_cap, "frame too large (more=%u btn=%u)",
                              fn_more.frameSize, fn_btn.frameSize);
        return -1;
    }
    if (has_vararg_call(src + fn_more.offset, fn_more.size) ||
        has_vararg_call(src + fn_btn.offset, fn_btn.size)) {
        if (err_buf) snprintf(err_buf, err_cap, "variable-argument call in hook function");
        return -1;
    }
    uint8_t m_base = (uint8_t)fn_more.frameSize;
    uint8_t rGlob = m_base, rKey = m_base + 1, rFn = m_base + 2, rArr = m_base + 3, rTmp = m_base + 4;

    uint8_t hook_more[256 * 8 + 64];
    size_t hm = 0;
    hook_more[hm++] = OP_NEW_ARRAY;
    hook_more[hm++] = rArr;
    w16(hook_more + hm, (uint16_t)fn_more.envSize);
    hm += 2;
    for (uint32_t s = 0; s < fn_more.envSize; s++) {
        hook_more[hm++] = OP_LOAD_FROM_ENVIRONMENT;
        hook_more[hm++] = rTmp;
        hook_more[hm++] = more_env_reg;
        hook_more[hm++] = (uint8_t)s;
        hook_more[hm++] = OP_PUT_OWN_BY_INDEX;
        hook_more[hm++] = rArr;
        hook_more[hm++] = rTmp;
        hook_more[hm++] = (uint8_t)s;
    }
    hook_more[hm++] = OP_GET_GLOBAL_OBJECT;
    hook_more[hm++] = rGlob;
    hm += enc_load_const_str(hook_more + hm, rKey, str_init_id);
    hook_more[hm++] = OP_GET_BY_VAL;
    hook_more[hm++] = rFn;
    hook_more[hm++] = rGlob;
    hook_more[hm++] = rKey;
    /* Tail: LoadConstUndefined rGlob (2) + LoadConstUInt8 rKey, slot (3) + Call3 rFn, rFn, rGlob, rArr, rKey (6) = 11 B */
    hook_more[hm++] = OP_JMP_FALSE;
    hook_more[hm++] = 3 + 11;
    hook_more[hm++] = rFn;
    hook_more[hm++] = OP_LOAD_CONST_UNDEFINED;
    hook_more[hm++] = rGlob;
    hook_more[hm++] = OP_LOAD_CONST_UINT8;
    hook_more[hm++] = rKey;
    hook_more[hm++] = (uint8_t)use_ch_slot;
    hook_more[hm++] = OP_CALL3;
    hook_more[hm++] = rFn;
    hook_more[hm++] = rFn;
    hook_more[hm++] = rGlob;
    hook_more[hm++] = rArr;
    hook_more[hm++] = rKey;

    /* Build Hook 2 (VoiceChatButtons useMemo): call __dngVcButtons(buttons, channelType) */
    uint8_t b_base = (uint8_t)fn_btn.frameSize;
    uint8_t b0 = b_base, b1 = b_base + 1, b2 = b_base + 2, b3 = b_base + 3, b4 = b_base + 4;
    uint8_t hook_btn[64];
    size_t hb = 0;
    hook_btn[hb++] = OP_GET_GLOBAL_OBJECT;
    hook_btn[hb++] = b0;
    hb += enc_load_const_str(hook_btn + hb, b1, str_btn_id);
    hook_btn[hb++] = OP_GET_BY_VAL;
    hook_btn[hb++] = b2;
    hook_btn[hb++] = b0;
    hook_btn[hb++] = b1;
    /* Tail: GetEnvironment (3) + LoadFromEnvironment (4) + LoadConstUndefined (2) + Call3 (6) = 15 B */
    hook_btn[hb++] = OP_JMP_FALSE;
    hook_btn[hb++] = 3 + 15;
    hook_btn[hb++] = b2;
    hook_btn[hb++] = OP_GET_ENVIRONMENT;
    hook_btn[hb++] = b3;
    hook_btn[hb++] = 0;
    hook_btn[hb++] = OP_LOAD_FROM_ENVIRONMENT;
    hook_btn[hb++] = b3;
    hook_btn[hb++] = b3;
    hook_btn[hb++] = 0;
    hook_btn[hb++] = OP_LOAD_CONST_UNDEFINED;
    hook_btn[hb++] = b4;
    hook_btn[hb++] = OP_CALL3;
    hook_btn[hb++] = b2;
    hook_btn[hb++] = b2;
    hook_btn[hb++] = b4;
    hook_btn[hb++] = btn_obj_reg;
    hook_btn[hb++] = b3;

    /* Splice both function bodies */
    uint32_t new_more_sz = fn_more.size + (uint32_t)hm;
    uint32_t new_btn_sz  = fn_btn.size + (uint32_t)hb;
    uint8_t *new_more = (uint8_t *)malloc(new_more_sz);
    uint8_t *new_btn  = (uint8_t *)malloc(new_btn_sz);
    if (!new_more || !new_btn) {
        free(new_more);
        free(new_btn);
        if (err_buf) snprintf(err_buf, err_cap, "OOM");
        return -1;
    }

    memcpy(new_more, src + fn_more.offset, more_ip);
    memcpy(new_more + more_ip, hook_more, hm);
    memcpy(new_more + more_ip + hm, src + fn_more.offset + more_ip, fn_more.size - more_ip);

    memcpy(new_btn, src + fn_btn.offset, btn_ip);
    memcpy(new_btn + btn_ip, hook_btn, hb);
    memcpy(new_btn + btn_ip + hb, src + fn_btn.offset + btn_ip, fn_btn.size - btn_ip);

    const char *adds[2] = { "__dngVcInit", "__dngVcButtons" };
    struct func_patch fps[2] = {
        { (uint32_t)fid_more,    new_more, new_more_sz, fn_more.frameSize + grow },
        { (uint32_t)fid_buttons, new_btn,  new_btn_sz,  fn_btn.frameSize + grow },
    };

    uint8_t *rebuilt = rebuild_hbc(src, &H, &S, adds, 2, fps, 2, out_len);
    free(new_more);
    free(new_btn);
    if (!rebuilt) {
        if (err_buf) snprintf(err_buf, err_cap, "HBC rebuild failed");
        return -1;
    }

    if (err_buf) {
        snprintf(err_buf, err_cap, "F%d@%u(env=%u,ch=%d)+F%d@%u(r%u) -> %zu B",
                 fid_more, more_ip, fn_more.envSize, use_ch_slot,
                 fid_buttons, btn_ip, btn_obj_reg, *out_len);
    }
    *out_buf = rebuilt;
    return 1;
}

int hbc_patch_overlay(const uint8_t *src, size_t src_len,
                      uint8_t **out_buf, size_t *out_len,
                      char *err_buf, size_t err_cap) {
    *out_buf = NULL;
    *out_len = 0;

    struct hbc_hdr H;
    struct hbc_sect S;
    if (parse_hbc_header(src, src_len, &H, &S) != 0) {
        if (err_buf) snprintf(err_buf, err_cap, "not a valid HBC v89 file");
        return -1;
    }

    int32_t s_dsl   = find_ascii_string_id(src, &H, &S, "discord-speaker-list");
    int32_t s_wrap  = find_ascii_string_id(src, &H, &S, "ActiveSpeakersChannelWrapper");
    int32_t s_set   = find_ascii_string_id(src, &H, &S, "useSpeakerIndicatorSettings");
    int32_t s_cmctx = find_ascii_string_id(src, &H, &S, "ChannelMemberContext");
    if (s_dsl < 0 || s_wrap < 0 || s_set < 0 || s_cmctx < 0) return 0; /* Not NPXS40297 */

    int fid_cont = -1, fid_dsl = -1;
    uint32_t cont_jmp_ip = 0, cont_jmp_sz = 0;

    for (uint32_t fid = 0; fid < H.functionCount; fid++) {
        struct hbc_fn f;
        read_fn_hdr(src, &S, fid, &f);
        if (f.size < 20 || f.offset + f.size > H.fileLength) continue;
        const uint8_t *code = src + f.offset;
        int has_dsl = 0, has_wrap = 0, has_set = 0, has_cmctx = 0;

        uint32_t p = 0, data_start = f.size;
        while (p < data_start) {
            uint8_t op = code[p];
            if (op >= 190 || OP_SIZE[op] == 0) break;
            uint32_t sz = OP_SIZE[op];
            if (p + sz > data_start) break;
            if (op == OP_SWITCH_IMM) {
                uint32_t tbl = align4(p + r32(code + p + 2));
                if (tbl < data_start) data_start = tbl;
            }
            if (STR_SZ[op]) {
                uint32_t sid = insn_str_id(code + p, op);
                if (sid == (uint32_t)s_dsl)   has_dsl = 1;
                if (sid == (uint32_t)s_wrap)  has_wrap = 1;
                if (sid == (uint32_t)s_set)   has_set = 1;
                if (sid == (uint32_t)s_cmctx) has_cmctx = 1;
            }
            p += sz;
        }

        if (has_wrap && has_set) {
            /* Find `LoadConstNull rX; JmpFalse[Long] Lret, rY` jumping to `Ret rX` */
            uint32_t q = 0;
            while (q < data_start) {
                uint8_t op = code[q];
                if (op >= 190 || OP_SIZE[op] == 0) break;
                uint32_t sz = OP_SIZE[op];
                if (q + sz > data_start) break;
                if (op == OP_LOAD_CONST_NULL && q + sz + 3 <= data_start) {
                    uint8_t nr = code[q + 1];
                    uint32_t jp = q + sz;
                    uint8_t jop = code[jp];
                    if (jop == OP_JMP_FALSE || jop == OP_JMP_FALSE_LONG) {
                        int32_t rel = (jop == OP_JMP_FALSE) ? (int8_t)code[jp + 1] : (int32_t)r32(code + jp + 1);
                        int64_t tgt = (int64_t)jp + rel;
                        if (tgt >= 0 && (uint32_t)tgt + 2 <= data_start &&
                            code[tgt] == OP_RET && code[tgt + 1] == nr) {
                            if (fid_cont >= 0) {
                                if (err_buf) snprintf(err_buf, err_cap, "ambiguous OverlayContainer (%d, %u)", fid_cont, fid);
                                return -1;
                            }
                            fid_cont = (int)fid;
                            cont_jmp_ip = jp;
                            cont_jmp_sz = OP_SIZE[jop];
                            break;
                        }
                    }
                }
                q += sz;
            }
        }

        if (has_dsl && has_cmctx) {
            if (fid_dsl >= 0) {
                if (err_buf) snprintf(err_buf, err_cap, "ambiguous DiscordSpeakersList (%d, %u)", fid_dsl, fid);
                return -1;
            }
            fid_dsl = (int)fid;
        }
    }

    if (fid_cont < 0 || fid_dsl < 0) {
        if (err_buf) snprintf(err_buf, err_cap, "overlay targets not found (cont=%d dsl=%d)", fid_cont, fid_dsl);
        return -1;
    }

    /* Locate DiscordSpeakersList module factory (creates closure fid_dsl) */
    int fid_mod = -1;
    uint32_t mod_ip = 0;
    uint8_t mod_env_reg = 0;
    for (uint32_t fid = 0; fid < H.functionCount; fid++) {
        struct hbc_fn f;
        read_fn_hdr(src, &S, fid, &f);
        if (f.size < 20 || f.offset + f.size > H.fileLength) continue;
        const uint8_t *code = src + f.offset;
        uint32_t p = 0, data_start = f.size;
        while (p < data_start) {
            uint8_t op = code[p];
            if (op >= 190 || OP_SIZE[op] == 0) break;
            uint32_t sz = OP_SIZE[op];
            if (p + sz > data_start) break;
            if (op == OP_SWITCH_IMM) {
                uint32_t tbl = align4(p + r32(code + p + 2));
                if (tbl < data_start) data_start = tbl;
            }
            if (op == OP_CREATE_CLOSURE || op == OP_CREATE_CLOSURE_LONG) {
                uint32_t cfid = (op == OP_CREATE_CLOSURE) ? r16(code + p + 3) : r32(code + p + 3);
                if (cfid == (uint32_t)fid_dsl) {
                    if (fid_mod >= 0) {
                        if (err_buf) snprintf(err_buf, err_cap, "ambiguous DSL factory (%d, %u)", fid_mod, fid);
                        return -1;
                    }
                    fid_mod = (int)fid;
                    mod_ip = p;
                    mod_env_reg = code[p + 2];
                }
            }
            p += sz;
        }
    }

    if (fid_mod < 0) {
        if (err_buf) snprintf(err_buf, err_cap, "DSL factory not found for F%d", fid_dsl);
        return -1;
    }

    struct hbc_fn fn_cont, fn_mod, fn_dsl;
    read_fn_hdr(src, &S, (uint32_t)fid_cont, &fn_cont);
    read_fn_hdr(src, &S, (uint32_t)fid_mod,  &fn_mod);
    read_fn_hdr(src, &S, (uint32_t)fid_dsl,  &fn_dsl);

    const uint32_t grow = HOOK_SCRATCH_REGS + HOOK_CALL_AREA;
    if (fn_cont.overflowed || fn_mod.overflowed || fn_dsl.overflowed ||
        fn_mod.envSize == 0 || fn_mod.envSize > 250 ||
        fn_mod.frameSize + grow > 0x7fu || fn_dsl.frameSize + grow > 0x7fu ||
        (cont_jmp_sz != 3 && cont_jmp_sz != 6)) {
        if (err_buf) snprintf(err_buf, err_cap, "unexpected overlay frame/env (mod=%u/%u dsl=%u)",
                              fn_mod.frameSize, fn_mod.envSize, fn_dsl.frameSize);
        return -1;
    }
    if (!check_no_jump_past(src + fn_mod.offset, fn_mod.size, mod_ip) ||
        has_vararg_call(src + fn_mod.offset, fn_mod.size) ||
        has_vararg_call(src + fn_dsl.offset, fn_dsl.size)) {
        if (err_buf) snprintf(err_buf, err_cap, "jump/vararg check failed in overlay functions");
        return -1;
    }

    uint32_t str_init_id = H.stringCount;
    uint32_t str_ren_id  = H.stringCount + 1u;

    /* Patch 1: ActiveSpeakerOverlayContainer — NOP out the !isEnabled early-return jump */
    uint8_t *new_cont = (uint8_t *)malloc(fn_cont.size);
    if (!new_cont) { if (err_buf) snprintf(err_buf, err_cap, "OOM"); return -1; }
    memcpy(new_cont, src + fn_cont.offset, fn_cont.size);
    for (uint32_t k = 0; k < cont_jmp_sz; k += 3) {
        new_cont[cont_jmp_ip + k + 0] = OP_MOV;
        new_cont[cont_jmp_ip + k + 1] = 0;
        new_cont[cont_jmp_ip + k + 2] = 0;
    }

    /* Patch 2: DiscordSpeakersList module factory — call __dngOvInit(envSlots, require) */
    uint8_t m_base = (uint8_t)fn_mod.frameSize;
    uint8_t rGlob = m_base, rKey = m_base + 1, rFn = m_base + 2, rArr = m_base + 3, rTmp = m_base + 4;
    uint8_t hook_mod[256 * 8 + 64];
    size_t hm = 0;
    hook_mod[hm++] = OP_NEW_ARRAY;
    hook_mod[hm++] = rArr;
    w16(hook_mod + hm, (uint16_t)fn_mod.envSize);
    hm += 2;
    for (uint32_t s = 0; s < fn_mod.envSize; s++) {
        hook_mod[hm++] = OP_LOAD_FROM_ENVIRONMENT;
        hook_mod[hm++] = rTmp;
        hook_mod[hm++] = mod_env_reg;
        hook_mod[hm++] = (uint8_t)s;
        hook_mod[hm++] = OP_PUT_OWN_BY_INDEX;
        hook_mod[hm++] = rArr;
        hook_mod[hm++] = rTmp;
        hook_mod[hm++] = (uint8_t)s;
    }
    hook_mod[hm++] = OP_GET_GLOBAL_OBJECT;
    hook_mod[hm++] = rGlob;
    hm += enc_load_const_str(hook_mod + hm, rKey, str_init_id);
    hook_mod[hm++] = OP_GET_BY_VAL;
    hook_mod[hm++] = rFn;
    hook_mod[hm++] = rGlob;
    hook_mod[hm++] = rKey;
    /* Tail: LoadConstUndefined rGlob (2) + LoadParam rKey, 3 (3) + Call3 (6) = 11 B */
    hook_mod[hm++] = OP_JMP_FALSE;
    hook_mod[hm++] = 3 + 11;
    hook_mod[hm++] = rFn;
    hook_mod[hm++] = OP_LOAD_CONST_UNDEFINED;
    hook_mod[hm++] = rGlob;
    hook_mod[hm++] = OP_LOAD_PARAM;
    hook_mod[hm++] = rKey;
    hook_mod[hm++] = 3;
    hook_mod[hm++] = OP_CALL3;
    hook_mod[hm++] = rFn;
    hook_mod[hm++] = rFn;
    hook_mod[hm++] = rGlob;
    hook_mod[hm++] = rArr;
    hook_mod[hm++] = rKey;

    /* Patch 3: DiscordSpeakersList ip=0 — if (globalThis.__dngOvRender) return __dngOvRender(); */
    uint8_t d_base = (uint8_t)fn_dsl.frameSize;
    uint8_t d0 = d_base, d1 = d_base + 1, d2 = d_base + 2;
    uint8_t hook_dsl[64];
    size_t hd = 0;
    hook_dsl[hd++] = OP_GET_GLOBAL_OBJECT;
    hook_dsl[hd++] = d0;
    hd += enc_load_const_str(hook_dsl + hd, d1, str_ren_id);
    hook_dsl[hd++] = OP_GET_BY_VAL;
    hook_dsl[hd++] = d2;
    hook_dsl[hd++] = d0;
    hook_dsl[hd++] = d1;
    /* Tail: LoadConstUndefined d0 (2) + Call1 d0, d2, d0 (4) + Ret d0 (2) = 8 B */
    hook_dsl[hd++] = OP_JMP_FALSE;
    hook_dsl[hd++] = 3 + 8;
    hook_dsl[hd++] = d2;
    hook_dsl[hd++] = OP_LOAD_CONST_UNDEFINED;
    hook_dsl[hd++] = d0;
    hook_dsl[hd++] = OP_CALL1;
    hook_dsl[hd++] = d0;
    hook_dsl[hd++] = d2;
    hook_dsl[hd++] = d0;
    hook_dsl[hd++] = OP_RET;
    hook_dsl[hd++] = d0;

    uint32_t new_mod_sz = fn_mod.size + (uint32_t)hm;
    uint32_t new_dsl_sz = fn_dsl.size + (uint32_t)hd;
    uint8_t *new_mod = (uint8_t *)malloc(new_mod_sz);
    uint8_t *new_dsl = (uint8_t *)malloc(new_dsl_sz);
    if (!new_mod || !new_dsl) {
        free(new_cont); free(new_mod); free(new_dsl);
        if (err_buf) snprintf(err_buf, err_cap, "OOM");
        return -1;
    }
    memcpy(new_mod, src + fn_mod.offset, mod_ip);
    memcpy(new_mod + mod_ip, hook_mod, hm);
    memcpy(new_mod + mod_ip + hm, src + fn_mod.offset + mod_ip, fn_mod.size - mod_ip);

    memcpy(new_dsl, hook_dsl, hd);
    memcpy(new_dsl + hd, src + fn_dsl.offset, fn_dsl.size);

    const char *adds[2] = { "__dngOvInit", "__dngOvRender" };
    struct func_patch fps[3] = {
        { (uint32_t)fid_cont, new_cont, fn_cont.size, fn_cont.frameSize },
        { (uint32_t)fid_mod,  new_mod,  new_mod_sz,   fn_mod.frameSize + grow },
        { (uint32_t)fid_dsl,  new_dsl,  new_dsl_sz,   fn_dsl.frameSize + grow },
    };

    uint8_t *rebuilt = rebuild_hbc(src, &H, &S, adds, 2, fps, 3, out_len);
    free(new_cont);
    free(new_mod);
    free(new_dsl);
    if (!rebuilt) {
        if (err_buf) snprintf(err_buf, err_cap, "overlay HBC rebuild failed");
        return -1;
    }

    if (err_buf) {
        snprintf(err_buf, err_cap, "cont=F%d@%u+mod=F%d@%u+dsl=F%d -> %zu B",
                 fid_cont, cont_jmp_ip, fid_mod, mod_ip, fid_dsl, *out_len);
    }
    *out_buf = rebuilt;
    return 1;
}

#ifdef HBC_PATCH_TEST
int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s <in.hbc> [out.hbc]\n", argv[0]); return 2; }
    FILE *f = fopen(argv[1], "rb");
    if (!f) { perror("fopen"); return 1; }
    fseek(f, 0, SEEK_END);
    size_t n = (size_t)ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *buf = (uint8_t *)malloc(n);
    if (fread(buf, 1, n, f) != n) { perror("fread"); return 1; }
    fclose(f);

    uint8_t *out = NULL;
    size_t out_len = 0;
    char msg[256] = {0};
    int rc = hbc_patch_voice_chat(buf, n, &out, &out_len, msg, sizeof(msg));
    if (rc == 0) rc = hbc_patch_overlay(buf, n, &out, &out_len, msg, sizeof(msg));
    printf("rc=%d msg=%s\n", rc, msg);
    if (rc == 1 && argc >= 3) {
        FILE *o = fopen(argv[2], "wb");
        if (o) { fwrite(out, 1, out_len, o); fclose(o); }
    }
    free(out);
    free(buf);
    return rc == 1 ? 0 : 1;
}
#endif
