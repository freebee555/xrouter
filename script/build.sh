#!/usr/bin/env bash

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

version="$(awk '
    /^\[package\][[:space:]]*$/ { in_pkg = 1; next }
    /^\[/ { in_pkg = 0 }
    in_pkg && /^version[[:space:]]*=/ {
        gsub(/.*=[[:space:]]*"|".*/, "", $0)
        print
        exit
    }
' Cargo.toml)"
echo "building xRouter Rust binary version $version"

mkdir -p bin
cargo build --release --locked ${@+"$@"} 2>/dev/null || cargo build --release ${@+"$@"}

host_os=$(uname -s | tr '[:upper:]' '[:lower:]')
host_arch=$(uname -m)
cp target/release/xrouter "bin/xrouter-${host_os}-${host_arch}-${version}"
echo "built bin/xrouter-${host_os}-${host_arch}-${version}"
