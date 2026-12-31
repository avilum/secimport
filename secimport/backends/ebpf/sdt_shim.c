/* Stable uprobe attachment points for CPython builds without static probes. */
#include <linux/types.h>
#include "maps.h"

/* The kernel can still observe syscalls after Python tears down its hooks.
 * Keep each slot alive independently of Python's allocator. */
__attribute__((visibility("default")))
char *secimport_slot(void)
{
    static __thread char filename[SECIMPORT_MODULE_LEN];
    return filename;
}

__attribute__((noinline, visibility("default")))
void secimport_context(const char *slot)
{
    __asm__ volatile("" : : "r"(slot));
}

__attribute__((noinline, visibility("default")))
void secimport_function_entry(const char *filename, const char *function, int line)
{
    __asm__ volatile("" : : "r"(filename), "r"(function), "r"(line));
}

__attribute__((noinline, visibility("default")))
void secimport_function_return(const char *filename, const char *function, int line)
{
    __asm__ volatile("" : : "r"(filename), "r"(function), "r"(line));
}
