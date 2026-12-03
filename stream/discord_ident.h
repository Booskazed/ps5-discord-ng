/* One consistent Discord client identity for every request the payload makes.
 *
 * Sign-in uses the web login flow (QR remote auth on discord.com/login), so the
 * payload presents itself as the Discord web client in Chrome on Windows
 * everywhere: the gateway IDENTIFY properties, the X-Super-Properties header
 * on REST calls, and the User-Agent on HTTPS and WebSocket connections. A thin
 * or mismatched fingerprint is a common reason Discord flags an account.
 */
#ifndef DISCORD_IDENT_H
#define DISCORD_IDENT_H

#ifdef __cplusplus
extern "C" {
#endif

/* Gateway capabilities the current web client sends in IDENTIFY. */
#define DNG_IDENT_CAPABILITIES 1767421

/* Fetch the live web build number once (falls back to a built-in value) and
 * create this launch's IDs. Call once at startup, before any Discord request. */
void dng_ident_init(void);

/* Chrome User-Agent matching the super properties. */
const char *dng_ident_user_agent(void);

/* JSON object text for IDENTIFY d.properties. */
const char *dng_ident_identify_props(void);

/* Extra REST headers ("Name: value\r\n" lines) for discord.com API calls:
 * Accept, Accept-Language, X-Debug-Options, X-Discord-Locale and
 * X-Super-Properties. Callers add Origin and Referer for the page they act from. */
const char *dng_ident_rest_headers(void);

#ifdef __cplusplus
}
#endif

#endif
