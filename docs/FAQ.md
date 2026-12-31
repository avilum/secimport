# Troubleshooting

**The loader cannot attach.** Check the kernel diagnostic, the architecture
of the executable, access to tracefs and the container's capability and
seccomp settings. A failed attach returns a nonzero status before a launched
script runs. [Installation requirements](INSTALL.md)

**The same script violates a trained policy.** Compare the logged filename and
syscall with the policy. Interpreter versions, file paths, caching, allocator
behavior, inputs and concurrency can change what the application calls.
Exercise those paths during training and review any added permissions.

**The target exited with status 159.** On the supported Linux architectures,
this is SIGSYS. With `--seccomp` it can indicate that the process attempted a
syscall outside the union of the policy. Retry a trusted workload in audit
mode to collect more context. A seccomp denial can precede the eBPF event.

**Why did the operation complete before SIGKILL?** Module-level eBPF checks
signal asynchronously. Use an appropriately reviewed seccomp policy when a
syscall must be stopped before execution. [Security model](../SECURITY.md)
