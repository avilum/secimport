#!/bin/sh
# Produce the native assets that go into a Linux installation.
set -eu
cd "$(dirname "$0")/.."
arch=$(uname -m)
case "$arch" in aarch64|x86_64) ;; *) echo "Unsupported architecture: $arch" >&2; exit 1 ;; esac
sh secimport/backends/ebpf/build.sh
target="$arch-unknown-linux-musl"
# Keep local checkout and Cargo registry paths out of distributed binaries.
export RUSTFLAGS="-C linker-flavor=ld.lld -C linker=rust-lld --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=$PWD=/src"
cargo build --release --locked --target "$target"
install -m 755 "target/$target/release/secimport" "secimport/backends/ebpf/bin/$arch/secimport"
