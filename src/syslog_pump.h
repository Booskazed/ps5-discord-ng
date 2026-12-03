/* Mirror Sony's own in-memory logs into discord-ng.log (diagnostics only).
 *
 * Read-only: uses mdbg_copyout, never writes to or attaches to the target.
 * Call each function about once per second from the resident watcher.
 */
#pragma once

#include <stdint.h>
#include <sys/types.h>

/* ScePartyDaemon log ring. ring_global = PartyDaemon eboot base + fw->pd_log_ring
 * (a global pointer to {u32 counter; char slot[0x7fd][0x100]}, slots "%08u: msg").
 * Every message is mirrored into discord-ng.log as "[pd] ...". */
void syslog_pump_party(pid_t pid, uintptr_t ring_global);

/* SceDiscordDaemon log ring (libdiscord's module log sink). sink_global =
 * libdiscord base + fw->ld_log_sink (a global pointer to the daemon's ring object:
 * +0x10 buffer, +0x18 capacity, +0x20 write position, +0x28 wrapped flag; entries
 * are NUL-terminated strings). Every message is mirrored as "[dd] ...". */
void syslog_pump_daemon(pid_t pid, uintptr_t sink_global);
