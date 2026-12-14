#ifndef HERMES_UI_H
#define HERMES_UI_H

#include <stdint.h>
#include <sys/types.h>

typedef uintptr_t (*fn_remote_mmap_rwx_t)(pid_t pid, uintptr_t gadget, size_t len);
typedef int (*fn_remote_read_t)(pid_t pid, uintptr_t addr, void *buf, size_t len);
typedef int (*fn_remote_write_t)(pid_t pid, uintptr_t addr, const void *buf, size_t len);

/* Install our chainable dynamic Hermes evaluateJavaScript hook into SceShellUI
 * (while already PT_ATTACHed) so any firmware/CDN revision of NPXS40036
 * (rnps-action-cards) gets the native Discord Voice Chat panel Go Live button.
 * Chains cleanly onto ps5-wh-widgets if installed. Returns 0 on success.
 */
int hermes_ui_install(pid_t shell_pid, uintptr_t gadget,
                      fn_remote_mmap_rwx_t r_mmap,
                      fn_remote_read_t r_read,
                      fn_remote_write_t r_write);

/* Poll for pending dynamic HBC patch requests from hermes_cave (call from
 * the resident watcher loop; fast no-op when idle). */
void hermes_ui_poll(pid_t shell_pid, fn_remote_read_t r_read, fn_remote_write_t r_write);

/* Clear cached cave/dst pointers when SceShellUI respawns. */
void hermes_ui_reset(void);

/* Whether this SceShellUI instance has already run NPXS40036 through our hook
 * (patched or prelude-only). 1 = yes, 0 = not yet (it was loaded before the
 * hook, or has not been loaded at all), -1 = unknown (no hook installed). */
int hermes_ui_ac_injected(pid_t shell_pid, fn_remote_read_t r_read);

#endif
