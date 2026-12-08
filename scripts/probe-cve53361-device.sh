#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
probe=/private/tmp/cve53361_probe
serial=${ANDROID_SERIAL:-}

adbx()
{
    if [ -n "$serial" ]; then
        adb -s "$serial" "$@"
    else
        adb "$@"
    fi
}

"$root/scripts/build-cve53361-probe.sh" "$probe"
adbx wait-for-device
adbx push "$probe" /data/local/tmp/cve53361_probe
adbx shell chmod 755 /data/local/tmp/cve53361_probe
adbx shell /data/local/tmp/cve53361_probe
