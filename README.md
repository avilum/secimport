# secimport

Trace a CPython application on Linux, identify the Python module responsible
for each system call, and build a policy from the trace. The Rust CLI runs on
x86-64 and AArch64 with stock CPython. It includes its libbpf loader, kernel
program and probe shim in one executable.

```sh
secimport trace --entrypoint app.py
secimport build
secimport run --entrypoint app.py --policy policy.yaml
```

Look in `trace.log` for records such as
`@modules_syscalls[/srv/app.py, write]: 3`. Review the generated
`policy.yaml`, then examine `sandbox.log` for calls outside the policy.
Training captures only the paths your workload exercised.

## Choosing an enforcement mode

| Option to `run` | Effect |
| --- | --- |
| Default | Record module-level violations and let the workload continue. |
| `--stop-on-violation` or `--kill-on-violation` | Signal the traced process when eBPF observes a module-level violation. The triggering syscall can take effect. |
| `--seccomp` | Install the union of allowed syscall numbers as a Linux seccomp filter before application code runs. An unlisted call terminates the process before the operation. Children inherit the filter. |

If you trained with an earlier Rust build, rerun `trace` and `build`.
New policies allow `brk` across modules because CPython may need it at shutdown.
`run` leaves existing policies unchanged. [Replay test](docs/PERFORMANCE.md#replay-on-python-314)

A policy can constrain process creation, socket creation and file mutations.
Code can still compute in Python, access inherited descriptors and use any
allowed syscall. Cooperative Python module attribution and syscall filtering
have different trust assumptions. [Security model](SECURITY.md)

## Try it

From the checkout, run `docker/build.sh` and `docker/run.sh`. Inside the
container, use `workload.py` as the entrypoint in the commands above. The
standalone CLI needs no Python packages, compiler, bpftrace or systemtap
installation. The optional Python API supports `secure_import` and legacy
template exports. [Installation](docs/INSTALL.md) · [Docker](docker/README.md)

## Performance

Parsing 100,000 small JSON records under `run --seccomp` took **195 ms**,
down from **897 ms** in the previous Rust build. The loop alone still
took **3.3×** as long as plain Python.

| Workload | Plain Python | Previous Rust build | 0.12.0rc1 |
| --- | ---: | ---: | ---: |
| Write one line and exit | 6 ms | 299 ms | 44 ms |
| Parse 100,000 records and exit | 73 ms | 897 ms | 195 ms |
| JSON loop alone | 41 ms | 708 ms | 132 ms |

Both Rust builds ran with `--seccomp`. Times are medians of 15 runs on
CPython 3.15.3, Linux ARM64.

Building a policy from 1,000 module/syscall pairs took **102 ms** with
the published 0.11.0 package, **14.4 ms** with the 0.12.0rc1 package and
**1.8 ms** with the standalone CLI. The old command also generated two
tracing scripts. [Method, ranges and audit timings](docs/PERFORMANCE.md)

## Verification

The kernel integration suite launches unmodified official Python images by
digest with networking disabled, a read-only root filesystem and a private
writable tmpfs. It checks syscall attribution, replay, attachment failure,
tracer loss and seccomp behavior with positive and negative controls.
[Image digests and test procedure](docs/TESTING.md)

[CLI reference](docs/CLI.md) · [Policy format](docs/YAML_PROFILES.md) ·
[Examples](docs/EXAMPLES.md) · [Contributing](docs/CONTRIBUTING.md) ·
[MIT license](LICENSE)
