#!/usr/bin/env bash

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

RUN_LIVE=0
CARGO_ARGS=()

for arg in "$@"; do
    case "$arg" in
        --live)
            RUN_LIVE=1
            ;;
        *)
            CARGO_ARGS+=("$arg")
            ;;
    esac
done

if [[ -n "${XROUTER_BIN:-}" ]]; then
    BIN="$XROUTER_BIN"
else
    cargo build ${CARGO_ARGS[@]+"${CARGO_ARGS[@]}"}
    BIN="./target/debug/xrouter"
fi

"$BIN" -version
"$BIN" check -rc script/debugrc
"$BIN" check -rc script/httprc

TMPDIR_TEST="$(mktemp -d)"
UPSTREAM_PID=""
DOWNSTREAM_PID=""

cleanup() {
    if [[ -n "$DOWNSTREAM_PID" ]] && kill -0 "$DOWNSTREAM_PID" 2>/dev/null; then
        kill -TERM "$DOWNSTREAM_PID" 2>/dev/null || true
        wait "$DOWNSTREAM_PID" 2>/dev/null || true
    fi
    if [[ -n "$UPSTREAM_PID" ]] && kill -0 "$UPSTREAM_PID" 2>/dev/null; then
        kill -TERM "$UPSTREAM_PID" 2>/dev/null || true
        wait "$UPSTREAM_PID" 2>/dev/null || true
    fi
    rm -rf "$TMPDIR_TEST"
}
trap cleanup EXIT INT TERM

cp script/debugrc "$TMPDIR_TEST/debugrc"
cp script/httprc "$TMPDIR_TEST/httprc"

"$BIN" -rc "$TMPDIR_TEST/debugrc" >"$TMPDIR_TEST/upstream.log" 2>&1 &
UPSTREAM_PID=$!

"$BIN" -rc "$TMPDIR_TEST/httprc" >"$TMPDIR_TEST/downstream.log" 2>&1 &
DOWNSTREAM_PID=$!

PAC_BODY=""
for _ in $(seq 1 50); do
    if ! kill -0 "$UPSTREAM_PID" 2>/dev/null || ! kill -0 "$DOWNSTREAM_PID" 2>/dev/null; then
        echo "xrouter process exited prematurely" >&2
        cat "$TMPDIR_TEST/upstream.log" "$TMPDIR_TEST/downstream.log" >&2 || true
        exit 1
    fi
    if PAC_BODY="$(curl -fsS --max-time 2 http://127.0.0.1:7788/pac 2>/dev/null)"; then
        break
    fi
    sleep 0.1
done

if [[ -z "$PAC_BODY" ]]; then
    echo "timed out waiting for http://127.0.0.1:7788/pac" >&2
    cat "$TMPDIR_TEST/upstream.log" "$TMPDIR_TEST/downstream.log" >&2 || true
    exit 1
fi

if [[ "$PAC_BODY" != *"FindProxyForURL"* ]] || [[ "$PAC_BODY" != *"PROXY 127.0.0.1:7788"* ]]; then
    echo "unexpected PAC response:" >&2
    echo "$PAC_BODY" >&2
    exit 1
fi
echo "PAC smoke check passed"

if [[ "$RUN_LIVE" -eq 1 ]]; then
    curl -fsS --max-time 10 -x http://127.0.0.1:7788 https://example.com >/dev/null
    echo "Live proxy smoke check passed"
fi
