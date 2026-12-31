# Linux kernel integration tests

On 2026-12-30, the 0.12.0rc1 executable passed on native ARM64 Linux
`7.3.7-orbstack` in all six official Python images. The SHA-256 was
`f0aebbebbb3bda8d6cd2f6ef611f978a6c0b3189e73c50d4d5a6d42bb6ffcc7d`.

| Tag at resolution | CPython | Image digest |
| --- | --- | --- |
| `python:3.11-slim` | 3.11.18 | `sha256:460ebf263e489b10d56154d7e3f4380623a3dbbb28c1c71d49a0a9766864801d` |
| `python:3.14-slim` | 3.14.11 | `sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0` |
| `python:latest` | 3.15.3 | `sha256:df4a11766eb1fc814c2c6ee97f40f2b1344721187b8ba625cd4339577823c1c3` |
| `python:slim` | 3.15.3 | `sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a` |
| `python:alpine` | 3.15.3 | `sha256:13776e2caf0d34b5e76aedb7cec8682d4912b694e2cfda15ec7391124c1d211b` |
| `python:3.16-rc-slim` | 3.16.0a3 | `sha256:3de9552f566e7435c779525807b5465a85ba7eb96d1698c46191b5983be6c985` |

The x86-64 executable also passed [the kernel suite](../tests/containers/suite.py)
with CPython 3.13.5 and Debian Linux `6.12.122+deb13-amd64` under QEMU.
That test used an emulated CPU and a separate x86-64 kernel. Its executable
had SHA-256 `6ab0f0a851bf04608079bcbb8c8ad60808577b9e85e783a1c9400d5c81d45c8f`.

## Reproduce

Pull the images before running the offline phase. Pass the exact digests from
the table to reproduce this run, or use the default tags to test current
builds. The runner resolves local tags to immutable digests and uses
`--pull=never` for every container.

```sh
for image in python:3.11-slim python:3.14-slim python:latest python:slim python:alpine python:3.16-rc-slim; do
    docker pull "$image"
done
python3 scripts/test_images.py --binary "secimport/backends/ebpf/bin/$(uname -m)/secimport" \
    --report /tmp/secimport-image-report.json
```

On Apple Silicon, use `secimport/backends/ebpf/bin/aarch64/secimport` for the Linux VM. On Linux
with a prepared tracefs mount, add `--tracefs /sys/kernel/tracing`. The suite grants
the supervisor BPF, PERFMON, SYS_PTRACE and SYS_ADMIN. The measured kernel
required SYS_ADMIN to attach uprobes even with tracefs already mounted. The image has a read-only root, private PID namespace, no network
and a tmpfs for the executable probes, policy outputs and file witnesses.
Three read-only inputs supply the executable, tests and syscall name tables.
The host kernel and Docker capability policy are part of the test environment.

## Assertions per image

- Trace an attributed `write`, require a completed trace footer, build a
  policy and replay in audit mode. Require three clean seccomp replays.
- Check that the workload has zero effective, permitted, inheritable and
  ambient capabilities and has `no_new_privs` set.
- Use harmless positive and negative controls for brk, exec, spawn, fork, socket,
  socketpair, unlink, rename, chmod and truncate. Require SIGSYS on denial.
  For file operations, also verify contents, filename and mode.
- Check that a generator restores its caller's filename after yielding and
  unwinding on two threads. Test denial with monitoring disabled.
  Fork a child and verify that it inherits kernel-enforced exec denial.
- Require a violation log and SIGKILL for an empty eBPF allowlist. Refuse to
  start the workload when attachment fails. Terminate the launched process
  if its attached tracer exits unexpectedly.

CI runs the matrix on native AArch64 and x86-64 Linux runners and publishes
a JSON report for each.
