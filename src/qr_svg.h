/* Self-contained QR Code SVG generator (Version 4-L, 33x33, up to 78 bytes).
 * Zero external dependencies — serves crisp SVG directly from the PS5.
 */
#ifndef QR_SVG_H
#define QR_SVG_H

#include <stddef.h>

/* Render `text` (up to 78 ASCII bytes) as an SVG string into `out`. Returns length or -1. */
int qr_render_svg(const char *text, char *out, size_t cap);

#endif
