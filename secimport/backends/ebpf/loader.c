/*
 * Userspace loader for the secimport eBPF program.
 *
 * It loads one CO-RE object, fills the allowlist, attaches the USDT probes
 * and the syscall tracepoint, then writes the trace summary itself.
 * bpftrace is not invoked.
 */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/types.h>

#include "maps.h"

#define NAME_SLOTS 1024
#define NAME_LEN 32

static volatile sig_atomic_t stop_requested;
static int log_all, log_network, log_files;
static char syscall_names[NAME_SLOTS][NAME_LEN];

static int process_is_gone(int pid)
{
    char path[64];
    char state[512];
    FILE *status;
    char *mark;

    if (kill(pid, 0) != 0)
        return 1;
    snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    status = fopen(path, "r");
    if (!status)
        return 1;
    if (!fgets(state, sizeof(state), status)) {
        fclose(status);
        return 1;
    }
    fclose(status);
    mark = strrchr(state, ')');
    return mark && mark[1] == ' ' && mark[2] == 'Z';
}

static void on_signal(int signo)
{
    (void)signo;
    stop_requested = 1;
}

static int watch_target(int pid, struct ring_buffer *events)
{
    int target = syscall(SYS_pidfd_open, pid, 0);
    struct pollfd fds[] = {
        { .fd = target, .events = POLLIN },
        { .fd = ring_buffer__epoll_fd(events), .events = POLLIN },
    };
    int result = 0;
    while (!stop_requested) {
        if (target < 0) {
            if (process_is_gone(pid))
                break;
            result = ring_buffer__poll(events, 200);
        } else {
            result = poll(fds, 2, -1);
            if (result < 0)
                result = -errno;
            else if (fds[0].revents)
                break;
            else if (fds[1].revents)
                result = ring_buffer__poll(events, 0);
        }
        if (result < 0 && result != -EINTR)
            break;
    }
    if (target >= 0)
        close(target);
    if (result < 0 && result != -EINTR)
        return result;
    /* An exit and the last violation can become readable together. */
    return ring_buffer__consume(events);
}

static int libbpf_print(enum libbpf_print_level level, const char *fmt, va_list args)
{
    if (level == LIBBPF_DEBUG)
        return 0;
    return vfprintf(stderr, fmt, args);
}

static void raise_memlock(void)
{
    struct rlimit limit = {RLIM_INFINITY, RLIM_INFINITY};

    if (setrlimit(RLIMIT_MEMLOCK, &limit) != 0)
        fprintf(stderr, "secimport: could not raise RLIMIT_MEMLOCK: %s\n", strerror(errno));
}

static int load_names(const char *path)
{
    FILE *file;
    char line[256];

    file = fopen(path, "r");
    if (!file) {
        fprintf(stderr, "LOADER_ERROR: open names %s: %s\n", path, strerror(errno));
        return -1;
    }
    while (fgets(line, sizeof(line), file)) {
        unsigned int id = 0;
        char name[NAME_LEN];

        if (sscanf(line, "%u %31s", &id, name) == 2 && id < NAME_SLOTS)
            snprintf(syscall_names[id], NAME_LEN, "%s", name);
    }
    fclose(file);
    return 0;
}

static const char *syscall_name(__u32 id)
{
    static char fallback[32];

    if (id < NAME_SLOTS && syscall_names[id][0] != '\0')
        return syscall_names[id];
    snprintf(fallback, sizeof(fallback), "sys_%u", id);
    return fallback;
}

static int load_allow(int fd, const char *path, int denylist)
{
    FILE *file;
    char line[512];
    __u32 allowed = 1;

    if (!path || path[0] == '\0')
        return 0;
    file = fopen(path, "r");
    if (!file) {
        fprintf(stderr, "LOADER_ERROR: open allow %s: %s\n", path, strerror(errno));
        return -1;
    }
    while (fgets(line, sizeof(line), file)) {
        char *tab;
        char *module;
        unsigned long id;
        struct secimport_module_syscall key;

        if (line[0] == '\n' || line[0] == '#')
            continue;
        tab = strchr(line, '\t');
        if (!tab)
            continue;
        *tab = '\0';
        module = tab + 1;
        module[strcspn(module, "\r\n")] = '\0';
        id = strtoul(line, NULL, 10);
        memset(&key, 0, sizeof(key));
        snprintf(key.module, sizeof(key.module), "%s", module);
        key.id = (__u32)id;
        if (bpf_map_update_elem(fd, &key, &allowed, BPF_ANY) != 0) {
            fprintf(stderr, "LOADER_ERROR: allow update %s %lu: %s\n", module, id, strerror(errno));
            fclose(file);
            return -1;
        }
        if (denylist) {
            key.id = (__u32)-1;
            if (bpf_map_update_elem(fd, &key, &allowed, BPF_ANY) != 0) {
                perror("LOADER_ERROR: updating supervised module");
                fclose(file);
                return -1;
            }
        }
    }
    fclose(file);
    return 0;
}

static int handle_violation(void *ctx, void *data, size_t size)
{
    FILE *out = ctx;
    struct secimport_violation event;

    if (!data || size < sizeof(event))
        return 0;
    memcpy(&event, data, sizeof(event));
    event.module[SECIMPORT_MODULE_LEN - 1] = '\0';
    const char *name = syscall_name(event.id);
    if (!event.violation && !(log_all || (log_network && !strcmp(name, "socket")) ||
        (log_files && (!strcmp(name, "open") || !strcmp(name, "openat") || !strcmp(name, "write")))))
        return 0;
    const char *label = event.violation ? "SECURITY PROFILE VIOLATED" : "SYSCALL";
    fprintf(out, "[%s]: %s called syscall %s (%u) pid %u\n", label, event.module, name, event.id, event.pid);
    fflush(out);
    if (event.violation)
        fprintf(stderr, "[%s]: %s called syscall %s (%u) pid %u\n", label, event.module, name, event.id, event.pid);
    return 0;
}

static int dump_counts(int fd, FILE *out)
{
    struct secimport_module_syscall key;
    struct secimport_module_syscall next;
    int err;

    memset(&next, 0, sizeof(next));
    err = bpf_map_get_next_key(fd, NULL, &next);
    while (err == 0) {
        __u64 count = 0;

        if (bpf_map_lookup_elem(fd, &next, &count) == 0) {
            next.module[SECIMPORT_MODULE_LEN - 1] = '\0';
            if (strpbrk(next.module, "\r\n\t")) {
                fprintf(stderr, "LOADER_ERROR: control character in module path\n");
                return -1;
            }
            fprintf(out, "@modules_syscalls[%s, %s]: %llu\n",
                    next.module, syscall_name(next.id), (unsigned long long)count);
        }
        key = next;
        err = bpf_map_get_next_key(fd, &key, &next);
    }
    return errno == ENOENT && !ferror(out) ? 0 : -1;
}

static struct bpf_link *attach_checked(struct bpf_link *link, const char *what)
{
    if (!link) {
        fprintf(stderr, "LOADER_ERROR: %s: %s\n", what, strerror(errno));
        return NULL;
    }
    return link;
}

static struct bpf_link *attach_python(struct bpf_program *program, int pid,
                                      const char *path, int shim, int entering)
{
    if (shim) {
        LIBBPF_OPTS(bpf_uprobe_opts, opts,
                    .func_name = entering ? "secimport_function_entry" : "secimport_function_return");
        return bpf_program__attach_uprobe_opts(program, pid, path, 0, &opts);
    }
    return bpf_program__attach_usdt(program, pid, path, "python",
                                    entering ? "function__entry" : "function__return", NULL);
}

static void usage(void)
{
    fprintf(stderr,
            "usage: secimport-loader --object FILE --pid PID --usdt FILE\n"
            "         --mode trace|sandbox --action none|stop|kill\n"
            "         --names FILE --output FILE [--allow FILE]\n");
}

int main(int argc, char **argv)
{
    const char *object_path = NULL;
    const char *usdt_path = NULL;
    const char *mode_name = "trace";
    const char *action_name = "none";
    const char *names_path = NULL;
    const char *allow_path = NULL;
    const char *output_path = NULL;
    int pid = 0;
    int shim = 0, context = 0;
    int i;
    struct bpf_object *object = NULL;
    struct bpf_program *entry = NULL;
    struct bpf_program *leave = NULL;
    struct bpf_program *sys_enter = NULL;
    struct bpf_map *config = NULL;
    struct bpf_map *allow_map = NULL;
    struct bpf_map *counts_map = NULL;
    struct bpf_map *events_map = NULL;
    struct bpf_link *entry_link = NULL;
    struct bpf_link *leave_link = NULL;
    struct bpf_link *exec_link = NULL, *exit_link = NULL;
    struct bpf_link *sys_link = NULL;
    struct ring_buffer *events = NULL;
    struct secimport_config cfg;
    FILE *output = NULL;
    __u32 zero = 0;
    int err = 1;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--object") == 0 && i + 1 < argc)
            object_path = argv[++i];
        else if (strcmp(argv[i], "--shim") == 0)
            shim = 1;
        else if (strcmp(argv[i], "--context") == 0)
            context = 1;
        else if (strcmp(argv[i], "--pid") == 0 && i + 1 < argc)
            pid = atoi(argv[++i]);
        else if (strcmp(argv[i], "--usdt") == 0 && i + 1 < argc)
            usdt_path = argv[++i];
        else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc)
            mode_name = argv[++i];
        else if (strcmp(argv[i], "--action") == 0 && i + 1 < argc)
            action_name = argv[++i];
        else if (strcmp(argv[i], "--names") == 0 && i + 1 < argc)
            names_path = argv[++i];
        else if (strcmp(argv[i], "--log") == 0 && i + 1 < argc) {
            const char *log = argv[++i];
            log_all = strstr(log, "all") != NULL;
            log_files = strstr(log, "files") != NULL;
            log_network = strstr(log, "network") != NULL;
        }
        else if (strcmp(argv[i], "--allow") == 0 && i + 1 < argc)
            allow_path = argv[++i];
        else if (strcmp(argv[i], "--output") == 0 && i + 1 < argc)
            output_path = argv[++i];
        else {
            usage();
            return 1;
        }
    }

    if (!object_path || !usdt_path || !names_path || !output_path || pid <= 0 ||
        (context && (shim || !strcmp(mode_name, "denylist")))) {
        usage();
        return 1;
    }

    memset(&cfg, 0, sizeof(cfg));
    cfg.tgid = 0;
    cfg.context = context;
    cfg.log_calls = log_all || log_files || log_network;
    if (strcmp(mode_name, "sandbox") == 0)
        cfg.mode = 1;
    else if (strcmp(mode_name, "denylist") == 0)
        cfg.mode = 2;
    else if (strcmp(mode_name, "trace") != 0) {
        fprintf(stderr, "LOADER_ERROR: unknown mode %s\n", mode_name);
        return 1;
    }
    if (strcmp(action_name, "kill") == 0)
        cfg.action = 9;
    else if (strcmp(action_name, "stop") == 0)
        cfg.action = 19;
    else if (strcmp(action_name, "none") != 0) {
        fprintf(stderr, "LOADER_ERROR: unknown action %s\n", action_name);
        return 1;
    }

    libbpf_set_print(libbpf_print);
    raise_memlock();
    if (load_names(names_path) != 0)
        return 1;

    output = fopen(output_path, "w");
    if (!output) {
        fprintf(stderr, "LOADER_ERROR: open output %s: %s\n", output_path, strerror(errno));
        return 1;
    }

    fprintf(output, "# secimport %s v1\n", mode_name);
    if (context && !cfg.mode)
        fprintf(output, "# runtime: cpython\n");
    fflush(output);

    object = bpf_object__open_file(object_path, NULL);
    if (!object) {
        fprintf(stderr, "LOADER_ERROR: open object %s: %s\n", object_path, strerror(errno));
        goto out;
    }
    entry = bpf_object__find_program_by_name(object, context ? "register_context" :
                                             shim ? "shim_entry" : "python_function_entry");
    leave = bpf_object__find_program_by_name(object, shim ? "shim_return" : "python_function_return");
    sys_enter = bpf_object__find_program_by_name(object, "on_sys_enter");
    struct bpf_program *clear = bpf_object__find_program_by_name(object, "clear_context");
    if (!entry || (context ? !clear : !leave) || !sys_enter) {
        fprintf(stderr, "LOADER_ERROR: object is missing a program\n");
        goto out;
    }
    struct bpf_program *program;
    bpf_object__for_each_program(program, object) {
        if (program != entry && program != sys_enter && program != (context ? clear : leave))
            bpf_program__set_autoload(program, false);
    }
    if (bpf_object__load(object) != 0) {
        fprintf(stderr, "LOADER_ERROR: load object failed (%s). The process needs CAP_BPF or to run as root.\n",
                strerror(errno));
        goto out;
    }

    config = bpf_object__find_map_by_name(object, "config_map");
    allow_map = bpf_object__find_map_by_name(object, "allow");
    counts_map = bpf_object__find_map_by_name(object, "counts");
    events_map = bpf_object__find_map_by_name(object, "events");
    if (!config || !allow_map || !counts_map || !events_map) {
        fprintf(stderr, "LOADER_ERROR: object is missing a map\n");
        goto out;
    }
    if (bpf_map__key_size(allow_map) != sizeof(struct secimport_module_syscall) ||
        bpf_map__key_size(counts_map) != sizeof(struct secimport_module_syscall)) {
        fprintf(stderr, "LOADER_ERROR: map key size does not match the loader\n");
        goto out;
    }
    if (bpf_map_update_elem(bpf_map__fd(config), &zero, &cfg, BPF_ANY) != 0) {
        fprintf(stderr, "LOADER_ERROR: config update: %s\n", strerror(errno));
        goto out;
    }
    if (load_allow(bpf_map__fd(allow_map), allow_path, cfg.mode == 2) != 0)
        goto out;

    events = ring_buffer__new(bpf_map__fd(events_map), handle_violation, output, NULL);
    if (!events) {
        fprintf(stderr, "LOADER_ERROR: ring buffer: %s\n", strerror(errno));
        goto out;
    }

    if (context) {
        exec_link = attach_checked(
            bpf_program__attach_tracepoint(clear, "sched", "sched_process_exec"), "attach exec");
        exit_link = attach_checked(
            bpf_program__attach_tracepoint(clear, "sched", "sched_process_exit"), "attach exit");
        if (!exec_link || !exit_link)
            goto out;
        LIBBPF_OPTS(bpf_uprobe_opts, opts, .func_name = "secimport_context");
        entry_link = attach_checked(
            bpf_program__attach_uprobe_opts(entry, pid, usdt_path, 0, &opts), "attach context");
    } else {
        entry_link = attach_checked(attach_python(entry, pid, usdt_path, shim, 1),
                                    "attach function__entry");
        leave_link = attach_checked(attach_python(leave, pid, usdt_path, shim, 0),
                                    "attach function__return");
    }
    if (!entry_link || (!context && !leave_link))
        goto out;
    sys_link = attach_checked(
        bpf_program__attach_tracepoint(sys_enter, "raw_syscalls", "sys_enter"),
        "attach raw_syscalls:sys_enter");
    if (!sys_link)
        goto out;

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    printf("ATTACHED\n");
    fflush(stdout);

    int result = watch_target(pid, events);
    if (result < 0) {
        fprintf(stderr, "LOADER_ERROR: poll: %s\n", strerror(-result));
        goto out;
    }
    if (bpf_map_lookup_elem(bpf_map__fd(config), &zero, &cfg) || cfg.incomplete) {
        fprintf(stderr, "LOADER_ERROR: incomplete trace (module name or BPF map capacity exceeded)\n");
        goto out;
    }
    if (dump_counts(bpf_map__fd(counts_map), output))
        goto out;
    fprintf(output, "# secimport complete\n");
    err = ferror(output) ? 1 : 0;

out:
    if (events)
        ring_buffer__free(events);
    if (entry_link)
        bpf_link__destroy(entry_link);
    if (leave_link)
        bpf_link__destroy(leave_link);
    if (sys_link)
        bpf_link__destroy(sys_link);
    if (exec_link)
        bpf_link__destroy(exec_link);
    if (exit_link)
        bpf_link__destroy(exit_link);
    if (object)
        bpf_object__close(object);
    if (output && fclose(output) != 0)
        err = 1;
    return err;
}
