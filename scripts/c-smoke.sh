#!/bin/sh
# Build libpbas.a and run the C ABI smoke test. Needs root and a C compiler.
set -e
cd "$(dirname "$0")/.."
cargo build --lib --quiet
cc -O1 -Wall -Iinclude tests/c/smoke.c target/debug/libpbas.a -lpthread -ldl -lm -o target/csmoke
./target/csmoke
