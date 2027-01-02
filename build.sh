#!/bin/sh
# Let native build tools (including CodeQL) compile the C sources from the
# repository root. docker/build.sh only packages an existing executable.
set -eu
cd "$(dirname "$0")"
if [ -z "${CLANG:-}" ] && [ -x /usr/bin/clang ]; then
    export CLANG=/usr/bin/clang
fi
exec sh secimport/backends/ebpf/build.sh
