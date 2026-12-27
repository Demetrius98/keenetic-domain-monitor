#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
if [ -x "$PWD/.tools/cargo/bin/cargo" ]; then
 export RUSTUP_HOME="$PWD/.tools/rustup" CARGO_HOME="$PWD/.tools/cargo"
 export PATH="$CARGO_HOME/bin:$PWD/.tools/py/ziglang:$PATH"
 export ZIG_GLOBAL_CACHE_DIR="$PWD/.tools/zig-cache" ZIG_LOCAL_CACHE_DIR="$PWD/.tools/zig-local"
fi
export CC_aarch64_unknown_linux_musl="$PWD/deploy/cc-arm64"
export AR_aarch64_unknown_linux_musl="$PWD/deploy/ar-arm64"
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
cargo build --release --target aarch64-unknown-linux-musl --locked "$@"
