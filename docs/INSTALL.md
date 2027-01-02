# Installation

## Standalone Linux executable

From this checkout on x86-64 or AArch64, install the executable matching the
machine that runs the interpreter.

```sh
install -m 0755 "secimport/backends/ebpf/bin/$(uname -m)/secimport" /usr/local/bin/secimport
secimport --version
```

Use stock CPython with the standard library and ctypes. The Linux kernel must
support BPF tracing, BTF, uprobes, syscall and scheduler tracepoints
(`sched_process_exec`, `sched_process_exit`) and ring buffers. The
supervisor needs an executable temporary directory, access to tracefs and
permission to attach probes. Set `TMPDIR` to select a different temporary
directory. Kernel lockdown and container security profiles can deny attachment.

## Python package

```sh
python3 -m pip install .
python3 -m secimport.cli --help
```

On supported Linux systems this entry point executes the packaged Rust binary
and selects the installing Python interpreter. PyYAML supports the Python API
and its template exporters. On macOS the package can build a policy offline.
Use a Linux VM or Docker for live eBPF tracing. [Docker instructions](../docker/README.md)

## Build from source

On Debian-family Linux, use Rust 1.85 or later and rustup.

```sh
sudo apt-get install clang gcc pkg-config libc6-dev libbpf-dev libelf-dev zlib1g-dev
rustup target add "$(uname -m)-unknown-linux-musl"
CLANG=/usr/bin/clang scripts/build_native.sh
```

The script compiles the C kernel program, native loader and shim, then builds
the musl Rust supervisor with the locked crates. It installs the result in
the architecture directory used by both packaging and Docker.

To compile just the C loader, probe shim and eBPF programs, run `./build.sh`
from the repository root on Linux with the same system packages. CodeQL
uses this entry point to observe compilation. Run `scripts/build_native.sh`
to embed changes in the Rust executable before building the Docker image.

If the static link fails with undefined `eu_search_tree_init` on Debian
trixie, use a self-contained `libelf.a` in the build environment. The
release candidate was linked with Debian bookworm's static libelf archive.
