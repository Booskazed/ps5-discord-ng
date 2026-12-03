#ifndef KMEM_LOCK_H
#define KMEM_LOCK_H

/* Process-wide lock for the SDK's kernel read/write primitive.
 *
 * Every kernel_*() helper and mdbg_copyout() in the payload SDK goes through one
 * shared pipe + overlapped IPv6 socket pair: each kernel read or write first
 * re-aims the pipe buffer with two setsockopt() calls, then read()s or write()s
 * the pipe. None of it is locked. Two threads using it at once can aim one
 * thread's data at the other thread's kernel address, corrupting kernel memory
 * (seen as an unkillable payload and, later, a console crash).
 *
 * build_payload.sh links with --wrap for each SDK entry point the payload uses;
 * kmem_lock.c's wrappers take this lock around every call. Hold it explicitly
 * around multi-call sequences that must not interleave with other threads
 * (sys_ptrace's save/raise/restore of this process's authid and caps). */

/* Call first thing in main(), before any thread is created. */
void kmem_lock_enable(void);

void kmem_lock(void);
void kmem_unlock(void);

#endif
