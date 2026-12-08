#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ndk=${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}

if [ -z "$ndk" ]; then
    for candidate in "$HOME"/Library/Android/sdk/ndk/*; do
        [ -d "$candidate" ] && ndk=$candidate
    done
fi
if [ -z "$ndk" ]; then
    echo "Set ANDROID_NDK_HOME to an Android NDK installation." >&2
    exit 1
fi

case "$(uname -s)" in
    Darwin) host=darwin-x86_64 ;;
    Linux) host=linux-x86_64 ;;
    *)
        echo "Unsupported build host: $(uname -s)" >&2
        exit 1
        ;;
esac

cc="$ndk/toolchains/llvm/prebuilt/$host/bin/aarch64-linux-android29-clang"
if [ ! -x "$cc" ]; then
    echo "Android NDK clang not found: $cc" >&2
    exit 1
fi

out=${1:-/private/tmp/cve81000_probe}
"$cc" -O2 -static -s -Wall -Wextra \
    -o "$out" "$root/native/cve81000/probe.c"

echo "Built CVE-2026-81000 preflight probe: $out"
shasum -a 256 "$out"
