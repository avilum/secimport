#!/bin/sh
# Compile the loader, probe shim and kernel program for the current Linux ABI.
set -eu
cd "$(dirname "$0")"
machine=$(uname -m)
case "$machine" in
    aarch64|x86_64) ;;
    *) echo "Unsupported architecture: $machine" >&2; exit 1 ;;
esac
mkdir -p "bin/$machine"
cc -O2 -static -Wall -Wextra -o "bin/$machine/secimport-loader" loader.c $(pkg-config --static --cflags --libs libbpf)
cc -O2 -shared -nostdlib -fPIC -o "bin/$machine/libsecimport_sdt.so" sdt_shim.c
strip "bin/$machine/secimport-loader"
for abi in aarch64 x86_64; do
    case "$abi" in
        aarch64) arch=arm64 ;;
        x86_64) arch=x86 ;;
    esac
    "${CLANG:-clang}" -O2 -g -target bpf -D__TARGET_ARCH_"$arch" \
        -I"/usr/include/$(cc -print-multiarch)" -Wall -c secimport.bpf.c -o "secimport.$abi.bpf.o"
done
