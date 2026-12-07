#!/bin/bash

set -euo pipefail

# One-command non-Docker installer/upgrader for xRouter + embedded Web dashboard on Linux (systemd).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

BIN_PATH=""
INSTALL_BIN="/usr/local/bin/xrouter"
CONF_DIR="/etc/xrouter"
SERVICE_FILE="/etc/systemd/system/xrouter.service"
PROXY_LISTEN="mixed://0.0.0.0:7777"
WEB_LISTEN="0.0.0.0:7778"
PARENT_SOCKS="socks5://127.0.0.1:1080"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --binary)
            BIN_PATH="$2"
            shift 2
            ;;
        --proxy)
            PARENT_SOCKS="$2"
            shift 2
            ;;
        --listen)
            PROXY_LISTEN="$2"
            shift 2
            ;;
        --web)
            WEB_LISTEN="$2"
            shift 2
            ;;
        -h|--help)
            cat <<EOF
Usage: sudo $0 [options]
  --binary <path>   Path to compiled Linux xrouter binary (auto-detected if omitted)
  --listen <addr>   Local proxy listen address (default: $PROXY_LISTEN)
  --web <addr>      Web dashboard listen address (default: $WEB_LISTEN)
  --proxy <addr>    Upstream proxy (default: $PARENT_SOCKS)
EOF
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            exit 1
            ;;
    esac
done

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    echo "Please run as root (e.g. sudo $0)" >&2
    exit 1
fi

ARCH="$(uname -m)"
case "$ARCH" in
    x86_64|amd64) TARGET_ARCH="amd64" ;;
    aarch64|arm64) TARGET_ARCH="arm64" ;;
    *) TARGET_ARCH="$ARCH" ;;
esac

VERSION="1.0.0"
if [[ -f "$REPO_ROOT/Cargo.toml" ]]; then
    PARSED_VERSION="$(awk '
        /^\[package\][[:space:]]*$/ { in_pkg = 1; next }
        /^\[/ { in_pkg = 0 }
        in_pkg && /^version[[:space:]]*=/ {
            gsub(/.*=[[:space:]]*"|".*/, "", $0)
            print
            exit
        }
    ' "$REPO_ROOT/Cargo.toml")"
    if [[ -n "$PARSED_VERSION" ]]; then
        VERSION="$PARSED_VERSION"
    fi
fi

if [[ -z "$BIN_PATH" ]]; then
    for candidate in \
        "$REPO_ROOT/target/release/xrouter" \
        "$REPO_ROOT/dist/xrouter-${VERSION}-linux-$TARGET_ARCH" \
        "$REPO_ROOT/xrouter" \
        "$PWD/xrouter"; do
        if [[ -f "$candidate" ]]; then
            BIN_PATH="$candidate"
            break
        fi
    done
fi

if [[ -z "$BIN_PATH" ]]; then
    if command -v cargo >/dev/null 2>&1 && [[ -f "$REPO_ROOT/Cargo.toml" ]]; then
        echo "No prebuilt binary found, building with Cargo..."
        (cd "$REPO_ROOT" && cargo build --release)
        BIN_PATH="$REPO_ROOT/target/release/xrouter"
    else
        echo "Could not find an xrouter Linux binary. Pass --binary /path/to/xrouter." >&2
        exit 1
    fi
fi

echo "Installing binary from $BIN_PATH -> $INSTALL_BIN"
install -m 0755 "$BIN_PATH" "$INSTALL_BIN"

mkdir -p "$CONF_DIR"
touch "$CONF_DIR/direct.sites" "$CONF_DIR/proxy.sites" "$CONF_DIR/block.sites"

if [[ -f "$CONF_DIR/config.json" ]]; then
    CONF_FILE="$CONF_DIR/config.json"
    echo "Keeping existing config at $CONF_FILE"
    GENERATED_CRED=""
elif [[ -f "$CONF_DIR/rc" ]]; then
    CONF_FILE="$CONF_DIR/rc"
    echo "Keeping existing config at $CONF_FILE"
    GENERATED_CRED=""
else
    CONF_FILE="$CONF_DIR/config.json"
    WEB_PASS="$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 16 || echo 'changeme123')"
    cat > "$CONF_FILE" <<EOF
{
  "inbounds": [
    { "type": "mixed", "listen": "$PROXY_LISTEN" }
  ],
  "outbounds": {
    "default": [
      "$PARENT_SOCKS"
    ]
  },
  "routing": {
    "raceDelay": "500ms"
  },
  "web": {
    "listen": "$WEB_LISTEN",
    "auth": "admin:$WEB_PASS",
    "sessionTtl": "7d"
  }
}
EOF
    chmod 0600 "$CONF_FILE"
    GENERATED_CRED="admin:$WEB_PASS"
fi

cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=xRouter Smart HTTP/SOCKS5/TPROXY Proxy and Web Dashboard
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$INSTALL_BIN -c $CONF_FILE
ExecReload=/bin/kill -HUP \$MAINPID
Restart=on-failure
RestartSec=3
LimitNOFILE=65536
AmbientCapabilities=CAP_NET_ADMIN

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now xrouter
systemctl restart xrouter

echo ""
echo "=== xRouter v${VERSION} installed & started ==="
echo "Service status  : systemctl status xrouter"
echo "Config file     : $CONF_FILE"
echo "Proxy listen    : $PROXY_LISTEN"
echo "Web dashboard   : http://<server-ip>:${WEB_LISTEN##*:}"
if [[ -n "$GENERATED_CRED" ]]; then
    echo "Web credentials : $GENERATED_CRED"
fi
echo "Hot-reload rules: systemctl reload xrouter"
echo "View logs       : journalctl -u xrouter -f"
