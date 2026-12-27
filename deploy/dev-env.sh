# Source from the repository root in a POSIX compatible shell.
if [ -x "$PWD/.tools/cargo/bin/cargo" ]; then
    export RUSTUP_HOME="$PWD/.tools/rustup" CARGO_HOME="$PWD/.tools/cargo"
    export PATH="$CARGO_HOME/bin:$PWD/.tools/py/ziglang:$PATH"
    export ZIG_GLOBAL_CACHE_DIR="$PWD/.tools/zig-cache" ZIG_LOCAL_CACHE_DIR="$PWD/.tools/zig-local"
fi
