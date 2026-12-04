#!/usr/bin/env bash

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

if [[ $# -ne 1 ]]; then
    echo "Usage: $0 <version>  (e.g. 1.0.0)" >&2
    exit 1
fi

version="$1"
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([+-][0-9A-Za-z.-]+)?$ ]]; then
    echo "Invalid version '$version': expected SemVer like 1.0.0" >&2
    echo "Usage: $0 <version>  (e.g. 1.0.0)" >&2
    exit 1
fi

rest="${version#*.}"
short_ver="V${version%%.*}.${rest%%.*}"

update_cargo_toml() {
    local file="Cargo.toml"
    local tmp
    tmp="$(mktemp "${file}.tmp.XXXXXX")"
    if ! awk -v ver="$version" '
        BEGIN { in_pkg = 0; updated = 0 }
        /^\[package\][[:space:]]*$/ { in_pkg = 1; print; next }
        /^\[/ { in_pkg = 0; print; next }
        in_pkg && /^version[[:space:]]*=/ && !updated {
            print "version = \"" ver "\""
            updated = 1
            next
        }
        { print }
        END { if (!updated) exit 1 }
    ' "$file" >"$tmp"; then
        rm -f "$tmp"
        echo "Failed to update version in $file" >&2
        exit 1
    fi
    mv "$tmp" "$file"
}

update_readme_line() {
    local file="$1"
    local prefix="$2"
    local new_line="$3"
    local tmp
    tmp="$(mktemp "${file}.tmp.XXXXXX")"
    if ! awk -v pfx="$prefix" -v repl="$new_line" '
        BEGIN { updated = 0 }
        index($0, pfx) == 1 && !updated {
            print repl
            updated = 1
            next
        }
        { print }
        END { if (!updated) exit 1 }
    ' "$file" >"$tmp"; then
        rm -f "$tmp"
        echo "Failed to update version line in $file" >&2
        exit 1
    fi
    mv "$tmp" "$file"
}

bt='`'
update_cargo_toml
update_readme_line "README.md" "当前版本：" "当前版本：${short_ver} (${bt}${version}${bt})"
update_readme_line "README-en.md" "Current version: " "Current version: ${short_ver} (${bt}${version}${bt})"

echo "Updated version to ${version} (${short_ver}) in Cargo.toml, README.md, and README-en.md."
echo "Run 'cargo check' or 'cargo build' to sync Cargo.lock."
