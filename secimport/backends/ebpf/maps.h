#ifndef SECIMPORT_MAPS_H
#define SECIMPORT_MAPS_H

#define SECIMPORT_MODULE_LEN 256

struct secimport_config {
    __u32 tgid;
    __u32 mode;
    __u32 action;
    __u32 incomplete;
    __u32 log_calls;
    __u32 context;
} __attribute__((packed));

struct secimport_module_state {
    __u32 supervised;
    char name[SECIMPORT_MODULE_LEN];
} __attribute__((packed));

struct secimport_module_syscall {
    char module[SECIMPORT_MODULE_LEN];
    __u32 id;
} __attribute__((packed));

struct secimport_violation {
    __u32 violation;
    __u32 pid;
    __u32 id;
    char module[SECIMPORT_MODULE_LEN];
} __attribute__((packed));

#endif
