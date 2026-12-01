#ifndef HERMES_UI_H
#define HERMES_UI_H

#include <stdint.h>
#include <sys/types.h>

typedef uintptr_t (*fn_remote_mmap_rwx_t)(pid_t pid, uintptr_t gadget, size_t len);
typedef int (*fn_remote_read_t)(pid_t pid, uintptr_t addr, void *buf, size_t len);
typedef int (*fn_remote_write_t)(pid_t pid, uintptr_t addr, const void *buf, size_t len);

/* Install our chainable Hermes evaluateJavaScript hook into SceShellUI (while already PT_ATTACHed)
 * so NPXS40003 (rnps-control-center) and NPXS40036 (rnps-action-cards) get native Discord Go Live
 * Options menu items & action handlers. Chains cleanly onto ps5-wh-widgets if installed.
 * Returns 0 on success.
 */
int hermes_ui_install(pid_t shell_pid, uintptr_t gadget,
                      fn_remote_mmap_rwx_t r_mmap,
                      fn_remote_read_t r_read,
                      fn_remote_write_t r_write);

#endif
