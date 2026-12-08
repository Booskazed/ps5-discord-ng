/* The Discord client identities the payload presents.
 *
 * Sign-in uses the web login flow (QR remote auth on discord.com/login), so
 * that flow presents the Discord web client in Chrome on Windows: the
 * X-Super-Properties header on its REST calls and the User-Agent on its HTTPS
 * and WebSocket connections.
 *
 * Once signed in, the payload's gateway client identifies exactly like the
 * PS5's own ShellUI Discord client (Sce.Vsh.DiscordAccessor), which uses the
 * same token on the same console. ShellUI makes no signed-in REST calls to
 * copy, so the payload's signed-in REST calls present the PS5's
 * SceDiscordDaemon, which does.
 */
#ifndef DISCORD_IDENT_H
#define DISCORD_IDENT_H

#ifdef __cplusplus
extern "C" {
#endif

/* ShellUI's gateway IDENTIFY (console-captured on FW 13.20): */
#define DNG_SHELLUI_INTENTS      786563
#define DNG_SHELLUI_CAPABILITIES 4144
#define DNG_SHELLUI_PROPERTIES   "{\"os\":\"Playstation\",\"browser\":\"PS5 GameBase\",\"version\":\"1.00\"}"

/* Fetch the live web build number once (falls back to a built-in value) and
 * create this launch's IDs. Runs on first use of dng_ident_rest_headers(). */
void dng_ident_init(void);

/* Chrome User-Agent matching the web super properties. */
const char *dng_ident_user_agent(void);

/* Web client super properties JSON matching X-Super-Properties (for OP 2 IDENTIFY). */
const char *dng_ident_web_properties(void);

/* PS5 SceDiscordDaemon User-Agent for signed-in WebSocket and REST calls. */
const char *dng_ident_console_user_agent(void);

/* Extra REST headers ("Name: value\r\n" lines) for the web sign-in flow:
 * Accept, Accept-Language, X-Debug-Options, X-Discord-Locale and
 * X-Super-Properties. Callers add Origin and Referer for the page they act from. */
const char *dng_ident_rest_headers(void);

/* REST headers ("Name: value\r\n" lines) the PS5's own SceDiscordDaemon sends:
 * its User-Agent and X-Super-Properties. For signed-in REST calls. */
const char *dng_ident_console_rest_headers(void);

#ifdef __cplusplus
}
#endif

#endif
