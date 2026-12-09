#!/system/bin/sh
L=/data/local/tmp/honeclick-soft.log
: > "$L"
log() { echo "[$(date)] $*" >> "$L"; }
log "custom soft reboot start"
/data/adb/ksud resetprop sys.boot_completed 0 >>"$L" 2>&1
for d in /data/adb/modules/*; do
  if [ -x "$d/emulated-soft-reboot.sh" ]; then
    timeout 15 "$d/emulated-soft-reboot.sh" >>"$L" 2>&1
  fi
done
log "stop"
/system/bin/stop
log "post-fs-data"
/data/adb/ksud post-fs-data >>"$L" 2>&1
log "start"
/system/bin/start
log "services"
/data/adb/ksud services >>"$L" 2>&1
i=0
while [ "$(getprop sys.boot_completed)" != "1" ] && [ "$i" -lt 180 ]; do
  sleep 1
  i=$((i + 1))
done
log "boot-completed"
/data/adb/ksud boot-completed >>"$L" 2>&1
log "done"
