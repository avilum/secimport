#!/bin/sh
# Build dependencies once. The timed container has no external network access.
set -eu
cd "$(dirname "$0")/../.."
arch=$(uname -m)
[ "$arch" != arm64 ] || arch=aarch64
image=secimport-app-bench
docker build -t "$image" - < scripts/benchmarks/Dockerfile
exec docker run --rm --pull=never --cpuset-cpus=0 --network=none --read-only \
    --tmpfs /tmp:rw,exec,nosuid,nodev,size=512m --pids-limit 128 \
    --cap-drop=ALL --cap-add=BPF --cap-add=PERFMON --cap-add=SYS_PTRACE --cap-add=SYS_ADMIN \
    --security-opt=no-new-privileges --security-opt=seccomp=unconfined -w /tmp \
    -v "$PWD/secimport/backends/ebpf/bin/$arch/secimport:/opt/secimport:ro" \
    -v "$PWD/scripts:/bench:ro" "$image" python /bench/benchmarks/run.py /opt/secimport "$@"
