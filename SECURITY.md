# Security model

The Rust supervisor starts a trusted CPython bootstrap in isolated mode, with
automatic site initialization deferred. The bootstrap loads the probe shim
and waits for the supervisor. The workload starts only after the loader
confirms attachment. The launched interpreter clears its effective, permitted
and inheritable capabilities and sets `no_new_privs`. Use a trusted interpreter,
standard library, startup environment, working directory, policy and supervisor.

**Module-level observation.** The eBPF program counts kernel syscalls for the
traced process and associates them with Python frames. For launched scripts
it reads the active filename from a thread-local buffer at syscall entry.
Python code can change the monitoring hooks or the buffer. Native code and
uninstrumented threads can lack Python frame context.
Forked children have distinct process IDs. A violation can be reported or
signal the target. An asynchronously signaled syscall can already have taken
effect. Ring-buffer pressure can also discard individual violation messages.

**Process-wide denial.** For launched workloads, `run --seccomp` installs a
kernel filter before application and site code. The filter synchronizes to
existing threads and is inherited by subsequent threads and processes. An
unlisted syscall terminates the process before the kernel executes it. This
filter considers architecture and syscall number. It grants the same union of
syscalls to every module. It does not distinguish filenames, socket addresses,
syscall arguments, or the contents of inherited file descriptors.

**Deployment boundary.** A Python program can execute arbitrary computations
and use any resource reachable through permitted operations. Keep secrets and
privileged interfaces outside the workload. Use separate identities, mount
and network namespaces, resource limits, and an external operator-controlled
log destination where the deployment needs those boundaries. The tracer
requires elevated privileges. Keep its filesystem and credentials trusted.

The regression suite verifies specific denial and lifecycle properties with
harmless local operations. [Test cases and measured results](docs/TESTING.md)

## Reporting a vulnerability

Use GitHub's private vulnerability reporting when available. Include the
secimport revision, kernel, architecture, interpreter version, relevant
policy and observed behavior. Keep sensitive details out of public issues.
[Report privately](https://github.com/avilum/secimport/security/advisories/new)
