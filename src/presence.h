/* Lightweight Discord Gateway v10 Rich Presence ("Playing <Game> on PlayStation 5").
 * Detects running PS5/PS4 games via sceKernelGetAppInfo + param.json / param.sfo
 * and sends OP 3 PRESENCE_UPDATE over libSceLibreSsl3 TLS WebSocket.
 */
#ifndef PRESENCE_H
#define PRESENCE_H

#include <stdint.h>

/* Start background Rich Presence thread. Copies token internally. Returns 0 on success. */
int presence_start(const char *token, uint32_t raw_mode);

/* Stop Rich Presence thread cleanly. */
void presence_stop(void);

#endif
