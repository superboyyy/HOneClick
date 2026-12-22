#!/system/bin/sh
set -eu
D="${1:-${HONOR_WORK:-/data/local/tmp/honor}}"
mkdir -p /data/adb/ksu/bin /data/adb/modules
cp "$D/ksud" /data/adb/ksud
chmod 755 /data/adb/ksud
/data/adb/ksud install
ln -sf /data/adb/ksud /data/adb/ksu/bin/su
ln -sf /data/adb/ksud /data/adb/ksu/bin/ksud
/data/adb/ksud feature set su_compat 1
/data/adb/ksud debug mark refresh
R="${HONOR_WORK:-$D}"
id > "$R/root_id" 2>/dev/null || true
chmod 644 "$R/root_id" 2>/dev/null || true
# Fallback for the old Wacom pre-report bug: if the microphone was already
# muted by a previous run, clear the microphone sensor-privacy switch.
/system/bin/cmd sensor_privacy disable 0 microphone 2>/dev/null || true
echo ROOT_STAGE_OK
