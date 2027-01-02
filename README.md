# secimport

**Do you know what your Python dependencies are doing?**

You update a package. Your tests still pass. Then a helper opens a socket.

```console
$ secimport run app.py
[SECURITY PROFILE VIOLATED]: /tmp/helper.py called syscall socket (198) pid 1799983
```

secimport traces Linux system calls back to Python modules. Build a policy
from a normal run, then see what changes. With `--seccomp`, the kernel blocks
calls outside the process-wide allowlist.

[Quickstart](#quickstart) · [Examples](docs/EXAMPLES.md) · [Benchmarks](docs/PERFORMANCE.md) · [Security model](SECURITY.md)

![A local helper starts opening sockets. Audit logs the call and seccomp stops the process.](docs/demo.gif)

## Quickstart

With Docker running, try the example from the repository root. The demo
creates a socket without connecting to anything.

```sh
docker/build.sh
docker/run.sh
```

Run these inside the container.

```sh
secimport doctor
secimport demo
```

`doctor` tests real eBPF attachment and seccomp replay. The demo first
trains a policy, then changes a local package and runs it twice. Audit
identifies the module. Seccomp terminates the changed process with SIGSYS.

| Try | What changes |
| --- | --- |
| `secimport demo -v` | A dependency opens a socket at import time. |
| `secimport demo agent` | A simulated agent tries to launch a shell. |
| `secimport demo update` | A package update starts listing a directory. |

## Trace your own app

Use stock CPython on Linux x86-64 or ARM64 with [tracing permissions](docs/INSTALL.md).
On macOS, run inside a Linux VM or [Docker](docker/README.md). The example
container includes `workload.py`. Your project files stay on the host.

```sh
secimport trace workload.py
secimport report
secimport build
secimport run workload.py
```

Replace `workload.py` with your entrypoint. Exercise the paths you expect
to allow, review `policy.yaml`, then try `secimport run workload.py --seccomp`.
If you retrace, run `secimport build` again to update the policy.

To compare a dependency update, save a trace before and after the change
at the same paths. [See a runnable example.](docs/EXAMPLES.md#compare-two-versions)

```sh
secimport report after.log --compare before.log
```

## Choosing an enforcement mode

| Option to `run` | Effect |
| --- | --- |
| Default | Record module-level violations and let the workload continue. |
| `--stop-on-violation` or `--kill-on-violation` | Signal the traced process when eBPF observes a module-level violation. The triggering syscall can take effect. |
| `--seccomp` | Install the union of allowed syscall numbers as a Linux seccomp filter before application code runs. An unlisted call terminates the process before the operation. Children inherit the filter. |

A policy can constrain process creation, socket creation and file mutations.
Code can still compute in Python, access inherited descriptors and use any
allowed syscall. Cooperative Python module attribution and syscall filtering
have different trust assumptions. [Security model](SECURITY.md)

## Performance

A **MobileNetV2** forward pass took **13.6 ms** with secimport and **12.8 ms**
with plain Python. The in-process FastAPI workload took **4×** as long
under supervision.

| Warm workload | Plain Python | `run --seccomp` | Time ratio |
| --- | ---: | ---: | ---: |
| PyTorch MobileNetV2, one image | 12.83 ms | 13.59 ms | 1.06× |
| SQLite, 50,000 indexed lookups | 26.27 ms | 50.12 ms | 1.91× |
| FastAPI, 500 in-process requests | 48.22 ms | 193.64 ms | 4.02× |

Medians of seven rounds on one ARM64 Linux CPU, CPython 3.11.18. The
inference row divides each 30-image loop by 30. Including startup, imports
and warm-up, the full MobileNet run took **2.05 s** versus **1.43 s**.
All outputs matched. MobileNet also logged module-level `mmap` alerts
on every replay. [Results, caveats and reproduction](docs/PERFORMANCE.md)

## How it works

The Rust CLI embeds a C loader, eBPF program and Python probe shim. No
custom CPython build or runtime compiler is needed. The optional Python API
includes `secure_import`. The longer `--entrypoint` syntax still works.

## Verification

The kernel integration suite launches unmodified official Python images by
digest with networking disabled, a read-only root filesystem and a private
writable tmpfs. It checks syscall attribution, replay, attachment failure,
tracer loss and seccomp behavior with positive and negative controls.
[Image digests and test procedure](docs/TESTING.md)

[CLI reference](docs/CLI.md) · [Policy format](docs/YAML_PROFILES.md) ·
[Examples](docs/EXAMPLES.md) · [Contributing](docs/CONTRIBUTING.md) ·
[MIT license](LICENSE)
