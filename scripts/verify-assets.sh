#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"

if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 -c ASSET_SHA256SUMS
elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c ASSET_SHA256SUMS
else
    echo "shasum or sha256sum is required" >&2
    exit 1
fi
