#!/bin/sh
set -eu
if [ -n "${PORT:-}" ]; then
    set -- --publish "127.0.0.1:$PORT:8000" secimport "$@"
else
    set -- --network=none secimport "$@"
fi
exec docker run --rm -it --pids-limit=128 \
    --cap-drop=ALL --cap-add=BPF --cap-add=PERFMON --cap-add=SYS_PTRACE --cap-add=SYS_ADMIN \
    --security-opt=no-new-privileges --security-opt=seccomp=unconfined "$@"
