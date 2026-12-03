/* Serializes the SDK kernel read/write primitive across threads; see kmem_lock.h. */
#include "kmem_lock.h"

#include <pthread.h>
#include <stdint.h>
#include <sys/types.h>

static pthread_mutex_t g_kmem_mtx;
static int g_kmem_on;

/* --wrap also redirects the SDK's own calls, including those its startup code
 * makes before libc (pthread_*) is resolved. Until main() calls kmem_lock_enable()
 * the process is single-threaded, so the wrappers pass straight through. */
void kmem_lock_enable(void) {
    pthread_mutexattr_t a;
    pthread_mutexattr_init(&a);
    pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);   /* wrappers nest inside sys_ptrace */
    pthread_mutex_init(&g_kmem_mtx, &a);
    pthread_mutexattr_destroy(&a);
    g_kmem_on = 1;
}

void kmem_lock(void) {
    if (g_kmem_on) pthread_mutex_lock(&g_kmem_mtx);
}

void kmem_unlock(void) {
    if (g_kmem_on) pthread_mutex_unlock(&g_kmem_mtx);
}

/* --wrap=NAME sends calls to __wrap_NAME; __real_NAME is the SDK's. */
#define KMEM_WRAP(ret, name, params, args) \
    ret __real_##name params;              \
    ret __wrap_##name params {             \
        kmem_lock();                       \
        ret r = __real_##name args;        \
        kmem_unlock();                     \
        return r;                          \
    }

KMEM_WRAP(int, mdbg_copyout, (pid_t pid, intptr_t addr, void *buf, size_t len), (pid, addr, buf, len))
KMEM_WRAP(int, kernel_proc_copyin, (pid_t pid, const void *buf, intptr_t addr, size_t len), (pid, buf, addr, len))
KMEM_WRAP(int, kernel_get_vmem_protection, (pid_t pid, intptr_t addr, size_t len), (pid, addr, len))
KMEM_WRAP(int, kernel_set_vmem_protection, (pid_t pid, intptr_t addr, size_t len, int prot), (pid, addr, len, prot))
KMEM_WRAP(int, kernel_mprotect, (pid_t pid, intptr_t addr, size_t size, int prot), (pid, addr, size, prot))
KMEM_WRAP(int, kernel_dynlib_handle, (pid_t pid, const char *basename, uint32_t *handle), (pid, basename, handle))
KMEM_WRAP(intptr_t, kernel_dynlib_resolve, (pid_t pid, uint32_t handle, const char *nid), (pid, handle, nid))
KMEM_WRAP(intptr_t, kernel_dynlib_mapbase_addr, (pid_t pid, uint32_t handle), (pid, handle))
KMEM_WRAP(uint32_t, kernel_get_fw_version, (void), ())
KMEM_WRAP(uint64_t, kernel_get_ucred_authid, (pid_t pid), (pid))
KMEM_WRAP(int32_t, kernel_set_ucred_authid, (pid_t pid, uint64_t authid), (pid, authid))
KMEM_WRAP(int32_t, kernel_get_ucred_caps, (pid_t pid, uint8_t caps[16]), (pid, caps))
KMEM_WRAP(int32_t, kernel_set_ucred_caps, (pid_t pid, const uint8_t caps[16]), (pid, caps))
