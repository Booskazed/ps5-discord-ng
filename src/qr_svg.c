/* Minimal, spec-compliant QR Code Version 4-L (33x33, 80 data + 20 EC codewords)
 * Byte-mode encoder + SVG renderer. Handles up to 78 ASCII bytes (Discord RA URLs are 67 bytes).
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "qr_svg.h"

#define QR_SZ 33

/* GF(256) with primitive polynomial 0x11d */
static uint8_t gf_mul(uint8_t x, uint8_t y) {
    uint8_t z = 0;
    for (int i = 7; i >= 0; i--) {
        z = (uint8_t)((z << 1) ^ ((z >> 7) * 0x1d));
        if ((y >> i) & 1) z ^= x;
    }
    return z;
}

/* Reed-Solomon remainder of degree 20 (Version 4-L: 1 block, 80 data, 20 EC) */
static void rs_compute_ec20(const uint8_t data[80], uint8_t ec[20]) {
    uint8_t gen[20];
    memset(gen, 0, sizeof(gen));
    gen[19] = 1;
    uint8_t root = 1;
    for (int i = 0; i < 20; i++) {
        for (int j = 0; j < 20; j++) {
            gen[j] = gf_mul(gen[j], root);
            if (j + 1 < 20) gen[j] ^= gen[j + 1];
        }
        root = gf_mul(root, 0x02);
    }
    memset(ec, 0, 20);
    for (int i = 0; i < 80; i++) {
        uint8_t factor = data[i] ^ ec[0];
        memmove(ec, ec + 1, 19);
        ec[19] = 0;
        for (int j = 0; j < 20; j++) ec[j] ^= gf_mul(gen[j], factor);
    }
}

static void set_func(uint8_t mod[QR_SZ][QR_SZ], uint8_t isf[QR_SZ][QR_SZ], int x, int y, int dark) {
    if (x < 0 || y < 0 || x >= QR_SZ || y >= QR_SZ) return;
    mod[y][x] = (uint8_t)(dark ? 1 : 0);
    isf[y][x] = 1;
}

static void draw_finder(uint8_t mod[QR_SZ][QR_SZ], uint8_t isf[QR_SZ][QR_SZ], int cx, int cy) {
    for (int dy = -4; dy <= 4; dy++) {
        for (int dx = -4; dx <= 4; dx++) {
            int adx = dx < 0 ? -dx : dx;
            int ady = dy < 0 ? -dy : dy;
            int d = adx > ady ? adx : ady;
            set_func(mod, isf, cx + dx, cy + dy, (d != 2 && d != 4));
        }
    }
}

static void draw_align(uint8_t mod[QR_SZ][QR_SZ], uint8_t isf[QR_SZ][QR_SZ], int cx, int cy) {
    for (int dy = -2; dy <= 2; dy++) {
        for (int dx = -2; dx <= 2; dx++) {
            int adx = dx < 0 ? -dx : dx;
            int ady = dy < 0 ? -dy : dy;
            int d = adx > ady ? adx : ady;
            set_func(mod, isf, cx + dx, cy + dy, d != 1);
        }
    }
}

/* Format bits for ECL=L (01) and mask (0..7) */
static void draw_format(uint8_t mod[QR_SZ][QR_SZ], uint8_t isf[QR_SZ][QR_SZ], int mask) {
    int data = (1 << 3) | (mask & 7); /* ECL L = 01 */
    int rem = data;
    for (int i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >> 9) * 0x537);
    int bits = ((data << 10) | rem) ^ 0x5412;

    for (int i = 0; i <= 5; i++) set_func(mod, isf, 8, i, (bits >> i) & 1);
    set_func(mod, isf, 8, 7, (bits >> 6) & 1);
    set_func(mod, isf, 8, 8, (bits >> 7) & 1);
    set_func(mod, isf, 7, 8, (bits >> 8) & 1);
    for (int i = 9; i < 15; i++) set_func(mod, isf, 14 - i, 8, (bits >> i) & 1);

    for (int i = 0; i < 8; i++) set_func(mod, isf, QR_SZ - 1 - i, 8, (bits >> i) & 1);
    for (int i = 8; i < 15; i++) set_func(mod, isf, 8, QR_SZ - 15 + i, (bits >> i) & 1);
    set_func(mod, isf, 8, QR_SZ - 8, 1); /* dark module */
}

int qr_render_svg(const char *text, char *out, size_t cap) {
    size_t len = strlen(text);
    if (len == 0 || len > 78) return -1;

    /* 1. Encode byte-mode bit stream into 80 data codewords */
    uint8_t cw[100];
    memset(cw, 0, sizeof(cw));
    int bitpos = 0;
    #define PUT_BITS(val, nbits) do { \
        for (int _i = (nbits) - 1; _i >= 0; _i--) { \
            if (((val) >> _i) & 1) cw[bitpos >> 3] |= (uint8_t)(1u << (7 - (bitpos & 7))); \
            bitpos++; \
        } \
    } while (0)

    PUT_BITS(0x4, 4);        /* Byte mode indicator */
    PUT_BITS((int)len, 8);   /* Char count (8 bits for V1-V9) */
    for (size_t i = 0; i < len; i++) PUT_BITS((uint8_t)text[i], 8);
    int rem = 80 * 8 - bitpos;
    if (rem > 4) rem = 4;
    PUT_BITS(0, rem);        /* Terminator */
    while (bitpos & 7) bitpos++;
    uint8_t pad = 0xec;
    while (bitpos < 80 * 8) {
        cw[bitpos >> 3] = pad;
        bitpos += 8;
        pad = (pad == 0xec) ? 0x11 : 0xec;
    }
    #undef PUT_BITS

    /* 2. Append 20 Reed-Solomon EC codewords */
    rs_compute_ec20(cw, cw + 80);

    /* 3. Draw function patterns */
    uint8_t mod[QR_SZ][QR_SZ];
    uint8_t isf[QR_SZ][QR_SZ];
    memset(mod, 0, sizeof(mod));
    memset(isf, 0, sizeof(isf));

    for (int i = 0; i < QR_SZ; i++) {
        set_func(mod, isf, 6, i, (i & 1) == 0);
        set_func(mod, isf, i, 6, (i & 1) == 0);
    }
    draw_finder(mod, isf, 3, 3);
    draw_finder(mod, isf, QR_SZ - 4, 3);
    draw_finder(mod, isf, 3, QR_SZ - 4);
    draw_align(mod, isf, 26, 26); /* Version 4 alignment pattern at (26, 26) */
    const int mask = 0;           /* Mask 0: (x + y) % 2 == 0 */
    draw_format(mod, isf, mask);

    /* 4. Place data + EC bits in zigzag columns, applying mask 0 */
    int bi = 0;
    for (int right = QR_SZ - 1; right >= 1; right -= 2) {
        if (right == 6) right = 5;
        int upward = ((right + 1) & 2) == 0;
        for (int vert = 0; vert < QR_SZ; vert++) {
            int y = upward ? (QR_SZ - 1 - vert) : vert;
            for (int j = 0; j < 2; j++) {
                int x = right - j;
                if (!isf[y][x]) {
                    int bit = 0;
                    if (bi < 100 * 8) {
                        bit = (cw[bi >> 3] >> (7 - (bi & 7))) & 1;
                        bi++;
                    }
                    if (((x + y) & 1) == 0) bit ^= 1; /* mask 0 */
                    mod[y][x] = (uint8_t)bit;
                }
            }
        }
    }

    /* 5. Emit compact SVG with 4-module quiet zone (viewBox 0 0 41 41) */
    int pos = snprintf(out, cap,
        "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 41 41' shape-rendering='crispEdges'>"
        "<rect width='41' height='41' fill='#fff'/><path fill='#000' d='");
    if (pos < 0 || (size_t)pos >= cap) return -1;
    for (int y = 0; y < QR_SZ; y++) {
        for (int x = 0; x < QR_SZ; x++) {
            if (!mod[y][x]) continue;
            int n = snprintf(out + pos, cap - (size_t)pos, "M%d,%dh1v1h-1z", x + 4, y + 4);
            if (n < 0 || (size_t)(pos + n) >= cap - 16) return -1;
            pos += n;
        }
    }
    int tail = snprintf(out + pos, cap - (size_t)pos, "'/></svg>");
    if (tail < 0 || (size_t)(pos + tail) >= cap) return -1;
    return pos + tail;
}
