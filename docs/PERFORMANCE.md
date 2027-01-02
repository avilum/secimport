# Measuring overhead

## Application benchmarks

On 2027-01-02 we ran the standalone ARM64 CLI on Linux `7.3.7-orbstack`
with CPython 3.11.18. The table gives **median elapsed milliseconds
(min–max)** across seven fresh processes per mode. Total time includes
imports, setup, warm-up, the measured loop and shutdown.

| Workload | Plain Python | `run --seccomp` |
| --- | ---: | ---: |
| MobileNetV2, 30 forward passes | 384.77 (379.32–399.95) | 407.59 (402.11–418.60) |
| MobileNetV2, total | 1432.74 (1415.84–1445.42) | 2046.98 (1999.55–2094.46) |
| SQLite, 50,000 lookups | 26.27 (25.46–27.99) | 50.12 (49.89–51.53) |
| SQLite, total | 49.05 (47.72–51.33) | 102.44 (100.88–115.88) |
| FastAPI, 500 requests | 48.22 (47.73–48.85) | 193.64 (188.87–199.75) |
| FastAPI, total | 297.99 (295.16–300.07) | 593.39 (584.01–641.87) |

- [MobileNetV2](../scripts/benchmarks/mobilenet.py) uses PyTorch 2.8.0
  and torchvision 0.23.0 with pretrained ImageNet V2 weights. One CPU thread,
  FP32, evaluation and inference mode. Five warm-up passes precede 30 forwards
  on a fixed synthetic 1×3×224×224 input. The timer excludes image decoding,
  preprocessing, weight loading and output verification. We compare the hash
  of all 1,000 output logits with a plain Python reference.
- [SQLite](../scripts/benchmarks/sqlite_lookup.py) reads an in-memory table
  of 10,000 rows by integer primary key. The result sum must equal 499,950,000.
- [FastAPI](../scripts/benchmarks/web.py) 0.116.1 serves sequential GETs through
  HTTPX 0.28.1's ASGI transport. Ten requests warm the route first. The timer
  includes client work, routing, JSON serialization and response checks.
  This measures in-process work without a server socket or network latency.

The [runner](../scripts/benchmarks/run.py) pins the container to CPU 0, uses
one training trace per workload, builds a policy, warms both commands once
and alternates their order. It requires successful exits, matching results,
a complete log and a write attributed to the script.

**Policy caveat.** All 21 timed seccomp replays completed. SQLite and FastAPI
reported no module violations. MobileNet produced 1, 3, 3, 2, 3, 5 and 1
alerts respectively. All 18 were `mmap` calls attributed to modules that
hadn't made that call during training. The process-wide filter allowed
`mmap` because other modules used it. We kept the original generated policy
and counted the alerts. Review representative traces before enabling
`--kill-on-violation`. These timings include the cost of logging.

### Reproduce

From the checkout with Docker and a Linux kernel that permits eBPF tracing,
run the following. The image build downloads the libraries and model weights.
The benchmark itself runs offline with the [test container permissions](TESTING.md).

```sh
scripts/benchmarks/run.sh
# Or pick one workload
scripts/benchmarks/run.sh --case mobilenet --repeats 7
```

The tested executable had SHA-256
`5a3539d7e4e322aa85a0a6ff8006771f612bec761613eb35f8fce1e6764666ee`.
The [Dockerfile](../scripts/benchmarks/Dockerfile) pins the top-level packages.
The base image tag and transitive dependencies may change.

## Earlier microbenchmarks

These are wall times from 2026-12-30 in milliseconds, reported as **median (min–max)**.
[The benchmark](../scripts/benchmark.py) starts a fresh process each time,
warms up each command once, then rotates the order over 15 rounds. All runs
used CPU 0 and a tmpfs working directory on ARM64 Linux `7.3.7-orbstack`.

## Building a policy

| `secimport build` on CPython 3.14.11 slim | Time (ms) |
| --- | ---: |
| Published 0.11.0 wheel | 101.88 (100.49–106.97) |
| 0.12.0rc1 wheel | 14.42 (13.93–15.78) |
| 0.12.0rc1 standalone executable | 1.78 (1.74–1.86) |

Each command read the same synthetic trace of 100 modules and 10 syscalls
per module. The benchmark checked all 1,000 pairs in both YAML and JSON
after timing. Version 0.11.0 also wrote `sandbox.bt` and `sandbox.d`.
The current CLI reads the YAML policy directly.

To repeat on Linux, use a fresh Python environment in the checkout.

```sh
before=$(mktemp -d)
python3 -m venv "$before"
"$before/bin/pip" install secimport==0.11.0 typer==0.15.1 click==8.1.8 rich==13.9.4
python3 -m pip install .
cli="secimport/backends/ebpf/bin/$(uname -m)/secimport"
python3 scripts/benchmark.py "$cli" --build "$before/bin/secimport" "$(command -v secimport)"
```

## Running Python

We ran the previous, unreleased Rust executable and 0.12.0rc1 back to
back in the same CPython 3.15.3 container. Each pass included a plain
Python control. The README uses the control from the second pass.

| Standalone CLI | One write, total | JSON, total | JSON loop alone |
| --- | ---: | ---: | ---: |
| Plain Python, first pass | 7.95 (6.10–16.48) | 75.59 (72.84–83.23) | 41.00 (40.21–42.90) |
| Previous `trace` | 292.08 (97.88–315.90) | 889.39 (886.18–913.12) | 710.30 (703.17–722.29) |
| Previous `run` | 291.67 (284.40–333.96) | 892.39 (885.45–908.81) | 707.34 (704.52–760.14) |
| Previous `run --seccomp` | 299.36 (287.95–341.93) | 897.09 (890.69–980.74) | 707.88 (701.49–731.60) |
| Plain Python, second pass | 5.94 (5.77–6.27) | 73.29 (72.11–77.33) | 40.57 (40.12–42.93) |
| RC `trace` | 44.04 (42.04–46.82) | 195.93 (192.38–227.08) | 132.87 (130.95–137.42) |
| RC `run` | 44.06 (41.91–58.03) | 194.94 (191.82–218.60) | 132.10 (129.04–135.99) |
| RC `run --seccomp` | 44.24 (41.89–50.04) | 194.88 (189.08–202.96) | 132.40 (129.54–137.63) |

Totals include startup and shutdown. The loop decodes `{"value":42}`
100,000 times and sums the values. Its timer excludes imports and output.

The [loader](../secimport/backends/ebpf/loader.c) now wakes on process exit
when Linux permits `pidfd_open`. Previously it could wait 200 ms. Python
tracks the active filename in each thread so the kernel can read it at
syscall entry. The JSON loop still takes about 3.3 times as long as plain
Python because tracking calls and returns costs time even without I/O.

Each workload trained its own policy before timing. Every trial checked
the exit status and output. Supervised trials also required an attributed
write, a complete log and no reported violations. The 0.11.0 tracer needs
static Python probes and uses x86-64 syscall numbers, so it cannot give a
valid live comparison on this ARM64 setup.

Run `python3 scripts/benchmark.py "$cli"` with [tracing permissions](INSTALL.md).
The [test report](TESTING.md) identifies the RC binaries. The previous
ARM64 executable had SHA-256
`3a74dd5210a19aae3537c61bfcd6e45364d2058c311192246ef8751e5f9df881`.
The official base images were
`python@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0`
for builds and
`python@sha256:df4a11766eb1fc814c2c6ee97f40f2b1344721187b8ba625cd4339577823c1c3`
for runtime.

## Replay on Python 3.14

On 3.14.11 slim the [integration workload](../tests/containers/subject.py)
used to print its last line and then die with `SIGSYS` in 10 of 10 seccomp
replays. The allocator called `brk` at shutdown, a call the trace missed.
The RC passed **10 of 10** fresh trace, build and replay cycles in both
audit and seccomp modes, with no reported violations.

New CPython policies list `brk` under `general_requirements`. The suite
also checks that explicitly denying it still terminates the process.

Reproduce with `python3 scripts/test_images.py python:3.14-slim --binary "$cli"`
after pulling the image. Use the build image digest above to pin the same version.

## Measuring your application

For a service, time requests after startup. For a command-line tool, time
the whole process. Keep the image, input and CPU allocation fixed. Compare
elapsed time and peak memory with plain Python, then check the exit status,
output and log for each run.
