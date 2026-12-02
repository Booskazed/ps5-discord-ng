/* Active PS5/PS4 game detector for Discord Rich Presence ("Playing <Game>").
 * Zero firmware-specific offsets: uses KERN_PROC_PROC + sceKernelGetAppInfo + param.json/param.sfo.
 */
#ifndef PRESENCE_H
#define PRESENCE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Returns 1 if a PS5/PS4 game is running (fills tid_out & name_out), 0 if on Home. */
int presence_detect_game(char *tid_out, size_t tid_cap, char *name_out, size_t name_cap);

#ifdef __cplusplus
}
#endif

#endif
