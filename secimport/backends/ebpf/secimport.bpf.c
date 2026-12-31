// SPDX-License-Identifier: GPL-2.0
/*
 * secimport native program.
 *
 * function__entry / function__return record which Python file is on the
 * stack. raw_syscalls:sys_enter counts those calls for the target process
 * and, in sandbox mode, signals it when the call is not on the allowlist.
 * Syscall numbers are not baked in: userspace fills the allow map at load.
 */
#include <linux/types.h>
#include <linux/bpf.h>
#include <stdbool.h>

#if defined(__TARGET_ARCH_arm64)
struct user_pt_regs {
    __u64 regs[31];
    __u64 sp;
    __u64 pc;
    __u64 pstate;
};
#elif defined(__TARGET_ARCH_x86)
struct pt_regs {
    unsigned long r15;
    unsigned long r14;
    unsigned long r13;
    unsigned long r12;
    unsigned long rbp;
    unsigned long rbx;
    unsigned long r11;
    unsigned long r10;
    unsigned long r9;
    unsigned long r8;
    unsigned long rax;
    unsigned long rcx;
    unsigned long rdx;
    unsigned long rsi;
    unsigned long rdi;
    unsigned long orig_rax;
    unsigned long rip;
    unsigned long cs;
    unsigned long eflags;
    unsigned long rsp;
    unsigned long ss;
};
#endif

#include <bpf/bpf_helpers.h>
#include <bpf/usdt.bpf.h>

#include "maps.h"

char LICENSE[] SEC("license") = "GPL";

struct trace_event_raw_sys_enter {
    unsigned short common_type;
    unsigned char common_flags;
    unsigned char common_preempt_count;
    int common_pid;
    long id;
    unsigned long args[6];
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct secimport_config);
} config_map SEC(".maps");

struct frame_key {
    __u32 tid;
    __u32 depth;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, __u32);
    __type(value, __u32);
} depths SEC(".maps");

/* Launched Python keeps the active filename in a thread-local buffer.
 * Only the outermost entry/return crosses the uprobe boundary. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, __u32);
    __type(value, __u64);
} contexts SEC(".maps");

/* Both a successful exec and thread exit invalidate the userspace slot.
 * Neither unwinds Python frames. The loader attaches this to both events. */
SEC("tracepoint/sched/sched_process_exec")
int clear_context(void *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tid = (__u32)pid_tgid, zero = 0;
    struct secimport_config *cfg = bpf_map_lookup_elem(&config_map, &zero);
    if (cfg && cfg->tgid == (pid_tgid >> 32))
        bpf_map_delete_elem(&contexts, &tid);
    return 0;
}

SEC("uprobe")
int BPF_KPROBE(register_context, const char *slot)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32, tid = (__u32)pid_tgid, zero = 0;
    struct secimport_config *cfg = bpf_map_lookup_elem(&config_map, &zero);
    __u64 address = (__u64)slot;

    if (!cfg)
        return 0;
    if (!cfg->tgid)
        cfg->tgid = tgid;
    if (cfg->tgid != tgid)
        return 0;
    if (!address) {
        bpf_map_delete_elem(&contexts, &tid);
    } else if (bpf_map_update_elem(&contexts, &tid, &address, BPF_ANY)) {
        cfg->incomplete = 1;
        if (cfg->action)
            bpf_send_signal(cfg->action);
    }
    return 0;
}

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32768);
    __type(key, struct frame_key);
    __type(value, struct secimport_module_state);
} frames SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, struct secimport_module_syscall);
    __type(value, __u32);
} allow SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, struct secimport_module_syscall);
    __type(value, __u64);
} counts SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

/* Per-CPU slots keep 256-byte filenames off the 512-byte BPF stack. */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct secimport_module_state);
} state_scratch SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, struct secimport_module_syscall);
} key_scratch SEC(".maps");

static __always_inline void remember_module(const char *filename, int entering)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32;
    __u32 tid = (__u32)pid_tgid;
    __u32 zero = 0;
    struct secimport_config *cfg;
    struct frame_key frame = { .tid = tid };
    __u32 *depth;

    /* PID-scoped uprobes identify the target even in a nested PID namespace. */
    cfg = bpf_map_lookup_elem(&config_map, &zero);
    if (!cfg)
        return;
    if (!cfg->tgid)
        cfg->tgid = tgid;
    if (cfg->tgid != tgid)
        return;
    depth = bpf_map_lookup_elem(&depths, &tid);
    frame.depth = depth ? *depth : 0;
    if (entering) {
        struct secimport_module_state *state = bpf_map_lookup_elem(&state_scratch, &zero);
        long len;
        frame.depth++;
        if (!state)
            goto incomplete;
        __builtin_memset(state, 0, sizeof(*state));
        len = bpf_probe_read_user_str(state->name, sizeof(state->name), filename);
        if (len <= 0 || len == sizeof(state->name))
            goto incomplete;
        /* An import restriction covers calls made on behalf of that module. */
        if (cfg->mode == 2 && frame.depth > 1) {
            struct frame_key caller = { .tid = tid, .depth = frame.depth - 1 };
            struct secimport_module_state *parent = bpf_map_lookup_elem(&frames, &caller);
            if (parent && parent->supervised) {
                __builtin_memcpy(state->name, parent->name, sizeof(state->name));
                state->supervised = 1;
            }
        }
        if (cfg->mode == 2 && !state->supervised) {
            struct secimport_module_syscall *key = bpf_map_lookup_elem(&key_scratch, &zero);
            if (!key)
                goto incomplete;
            __builtin_memcpy(key->module, state->name, sizeof(key->module));
            key->id = (__u32)-1; /* module marker populated by the loader */
            state->supervised = bpf_map_lookup_elem(&allow, key) != 0;
        }
        if (bpf_map_update_elem(&frames, &frame, state, BPF_ANY))
            goto incomplete;
        if (bpf_map_update_elem(&depths, &tid, &frame.depth, BPF_ANY))
            goto incomplete;
    } else if (frame.depth) {
        bpf_map_delete_elem(&frames, &frame);
        if (frame.depth == 1)
            bpf_map_delete_elem(&depths, &tid);
        else if (depth)
            (*depth)--;
    }
    return;

incomplete:
    cfg->incomplete = 1;
    if (cfg->action)
        bpf_send_signal(cfg->action);
}

SEC("usdt")
int BPF_USDT(python_function_entry, const char *filename, const char *funcname, int lineno)
{
    (void)funcname;
    (void)lineno;
    remember_module(filename, 1);
    return 0;
}

SEC("usdt")
int BPF_USDT(python_function_return, const char *filename, const char *funcname, int lineno)
{
    (void)filename;
    (void)funcname;
    (void)lineno;
    remember_module(0, 0);
    return 0;
}

SEC("uprobe")
int BPF_KPROBE(shim_entry, const char *filename)
{
    remember_module(filename, 1);
    return 0;
}

SEC("uprobe")
int shim_return(struct pt_regs *ctx)
{
    remember_module(0, 0);
    return 0;
}

SEC("tracepoint/raw_syscalls/sys_enter")
int on_sys_enter(struct trace_event_raw_sys_enter *ctx)
{
    __u64 pid_tgid;
    __u32 tgid;
    __u32 tid;
    __u32 zero = 0;
    __u32 id;
    __u32 *depth;
    struct frame_key frame = {};
    __u32 slot = 0;
    struct secimport_config *cfg;
    struct secimport_module_state *state;
    struct secimport_module_syscall *key;
    __u64 *counter;
    __u64 one = 1;
    int allowed;

    if (ctx->id < 0)
        return 0;

    pid_tgid = bpf_get_current_pid_tgid();
    tgid = pid_tgid >> 32;
    tid = (__u32)pid_tgid;
    cfg = bpf_map_lookup_elem(&config_map, &zero);
    if (!cfg || cfg->tgid == 0 || cfg->tgid != tgid)
        return 0;

    id = (__u32)ctx->id;
    key = bpf_map_lookup_elem(&key_scratch, &slot);
    if (!key)
        return 0;
    __builtin_memset(key, 0, sizeof(*key));
    if (cfg->context) {
        __u64 *address = bpf_map_lookup_elem(&contexts, &tid);
        if (address) {
            long len = bpf_probe_read_user_str(key->module, sizeof(key->module),
                                               (const void *)*address);
            if (len <= 0 || len == sizeof(key->module)) {
                cfg->incomplete = 1;
                if (cfg->action)
                    bpf_send_signal(cfg->action);
                return 0;
            }
        }
    } else {
        depth = bpf_map_lookup_elem(&depths, &tid);
        frame.tid = tid;
        frame.depth = depth ? *depth : 0;
        state = bpf_map_lookup_elem(&frames, &frame);
        if (state)
            __builtin_memcpy(key->module, state->name, SECIMPORT_MODULE_LEN);
    }
    key->id = id;
    counter = bpf_map_lookup_elem(&counts, key);
    if (counter)
        __sync_fetch_and_add(counter, 1);
    else if (bpf_map_update_elem(&counts, key, &one, BPF_NOEXIST)) {
            counter = bpf_map_lookup_elem(&counts, key);
            if (counter)
                __sync_fetch_and_add(counter, 1);
            else
                cfg->incomplete = 1;
        }

    if (cfg->mode == 0)
        return 0;

    allowed = bpf_map_lookup_elem(&allow, key) != 0;
    if (cfg->mode == 2) {
        allowed = !allowed;
    } else if (!allowed) {
        struct secimport_module_syscall *general;

        slot = 1;
        general = bpf_map_lookup_elem(&key_scratch, &slot);
        if (general) {
            __builtin_memset(general, 0, sizeof(*general));
            __builtin_memcpy(general->module, "general_requirements", sizeof("general_requirements"));
            general->id = id;
            allowed = bpf_map_lookup_elem(&allow, general) != 0;
        }
    }
    if (allowed && !cfg->log_calls)
        return 0;

    {
        struct secimport_violation *event;

        event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
        if (event) {
            event->violation = !allowed;
            event->pid = tgid;
            event->id = id;
            __builtin_memcpy(event->module, key->module, SECIMPORT_MODULE_LEN);
            bpf_ringbuf_submit(event, 0);
        }
    }

    if (!allowed && cfg->action)
        bpf_send_signal(cfg->action);
    return 0;
}
