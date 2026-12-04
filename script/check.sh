#!/usr/bin/env bash

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

RUN_FMT=0
TEST_ARGS=()
CARGO_ARGS=()

for arg in "$@"; do
    case "$arg" in
        --fmt)
            RUN_FMT=1
            ;;
        --lib)
            TEST_ARGS+=(--lib)
            ;;
        *)
            CARGO_ARGS+=("$arg")
            ;;
    esac
done

if [[ "$RUN_FMT" -eq 1 ]]; then
    cargo fmt --all -- --check
fi

cargo clippy --all-targets ${CARGO_ARGS[@]+"${CARGO_ARGS[@]}"} -- -D warnings
cargo test ${TEST_ARGS[@]+"${TEST_ARGS[@]}"} ${CARGO_ARGS[@]+"${CARGO_ARGS[@]}"}
