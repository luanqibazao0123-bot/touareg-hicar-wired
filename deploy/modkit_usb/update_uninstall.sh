#!/bin/ksh
# Touareg CR7 (MH2p / QNX 6.6) Huawei HiCar v2.0.13 - ModKit USB Uninstaller
# Restores MirrorLink slot ONLY; 100% preserves ICCOA / CarLife / CarPlay / Android Auto!

export PATH=/sbin:/usr/sbin:/bin:/usr/bin:/mnt/app/armle/sbin:/mnt/app/armle/usr/sbin:/mnt/app/armle/bin:/mnt/app/armle/usr/bin:$PATH

if [ -n "$MOD_PATH" ] && [ -d "$MOD_PATH/payload" ]; then
    UPDATE_DIR="$MOD_PATH"
else
    case "$0" in
        */*) SCRIPT_DIR="${0%/*}" ;;
        *)   SCRIPT_DIR="." ;;
    esac
    UPDATE_DIR=$(cd "$SCRIPT_DIR" 2>/dev/null && pwd)
fi
PAYLOAD_DIR="$UPDATE_DIR/payload"
SKIN_DIR="$PAYLOAD_DIR/skin"
MOD_ROOT_DIR=$(cd "$UPDATE_DIR/.." 2>/dev/null && pwd)

APP_ROOT="${HICAR20_APP_ROOT:-${HICAR_APP_ROOT:-/mnt/app}}"
SYS_ROOT="${HICAR20_SYS_ROOT:-${HICAR_SYS_ROOT:-/mnt/system}}"
PERSIST_ROOT="${HICAR20_PERSIST_ROOT:-${HICAR_PERSIST_ROOT:-/mnt/persist_new}}"
OTA_ROOT="${HICAR20_OTA_ROOT:-${HICAR_OTA_ROOT:-/mnt/ota}}"
TMP_ROOT="${HICAR20_TMP_ROOT:-${HICAR_TMP_ROOT:-/tmp}}"
SKIP_MOUNT="${HICAR20_SKIP_MOUNT:-${HICAR_SKIP_MOUNT:-0}}"
SKIP_RESTART="${HICAR20_SKIP_RESTART:-${HICAR_SKIP_RESTART:-0}}"
SKIP_EXEC="${HICAR20_SKIP_EXEC:-${HICAR_SKIP_EXEC:-0}}"

echo "================================================================"
echo " Touareg Huawei HiCar v2.0.13 - ModKit USB Uninstaller"
echo " RELEASE_VERSION : ${RELEASE_VERSION:-unknown}"
echo "================================================================"

ensure_modkit_rw() {
    if [ "$SKIP_MOUNT" != "1" ]; then
        sync
        mount -uw "$APP_ROOT" 2>/dev/null
        mount -uw "$OTA_ROOT" 2>/dev/null
    fi
}

if [ -n "$OEM" ] && [ "$OEM" != "VW" ]; then
    echo "ABORT: unsupported OEM=$OEM"
    ensure_modkit_rw
    exit 1
fi

if [ "$SKIP_MOUNT" != "1" ]; then
    [ ! -e "$APP_ROOT/eso" ] && { mkdir -p "$APP_ROOT" 2>/dev/null; mount -t qnx6 /dev/mnanda0t177.1 "$APP_ROOT" 2>/dev/null; }
    mount -uw "$APP_ROOT" 2>/dev/null
    [ ! -e "$SYS_ROOT/etc/eso/production/smartphone_integrator.json" ] && { mkdir -p "$SYS_ROOT" 2>/dev/null; mount -o noatime,nosuid,noexec /dev/fs0p1 "$SYS_ROOT" 2>/dev/null; }
    [ ! -e "$OTA_ROOT" ] && { mkdir -p "$OTA_ROOT" 2>/dev/null; mount -t qnx6 /dev/mnanda0t177.16 "$OTA_ROOT" 2>/dev/null; }
    mount -uw "$OTA_ROOT" 2>/dev/null
fi

ICON_RESTORE="not_present"
if [ -f "$APP_ROOT/eso/bin/apps/touareg_hicar/icon_on_mirrorlink" ] || [ -d "$PERSIST_ROOT/backup/hicar_icon" ]; then
    UN_SH=""
    if [ -f "$SKIN_DIR/uninstall_hicar_icon.sh" ]; then
        UN_SH="$SKIN_DIR/uninstall_hicar_icon.sh"
    elif [ -f "$PERSIST_ROOT/backup/hicar_icon/uninstall_hicar_icon.sh" ]; then
        UN_SH="$PERSIST_ROOT/backup/hicar_icon/uninstall_hicar_icon.sh"
    fi
    if [ -n "$UN_SH" ]; then
        HICAR_APP_ROOT="$APP_ROOT" \
        HICAR_SKIN_DIR="$APP_ROOT/eso/hmi/lsd/Resources/skin3" \
        HICAR_APP_DIR="$APP_ROOT/eso/bin/apps/touareg_hicar" \
        HICAR_BACKUP_DIR="$PERSIST_ROOT/backup" \
        HICAR_TMP_ROOT="$TMP_ROOT" \
        HICAR_SKIP_MOUNT="$SKIP_MOUNT" \
        sh "$UN_SH" --no-reboot
        IRC=$?
        if [ "$IRC" -eq 0 ]; then
            ICON_RESTORE="restored_to_oem"
        else
            ICON_RESTORE="restore_warn (rc=$IRC)"
        fi
    fi
fi

EXTRA_ARGS=""
[ -f "$MOD_ROOT_DIR/purge_keys.txt" ] && EXTRA_ARGS="--purge-keys"

HICAR20_APP_ROOT="$APP_ROOT" HICAR20_SYS_ROOT="$SYS_ROOT" HICAR20_PERSIST_ROOT="$PERSIST_ROOT" \
HICAR20_OTA_ROOT="$OTA_ROOT" HICAR20_TMP_ROOT="$TMP_ROOT" HICAR20_SKIP_MOUNT="$SKIP_MOUNT" \
HICAR20_SKIP_RESTART="$SKIP_RESTART" \
sh "$PAYLOAD_DIR/uninstall_hicar.sh" --no-reboot $EXTRA_ARGS
RC=$?

rm -rf "$OTA_ROOT/modkit/Mods/VW_HiCar" 2>/dev/null
ensure_modkit_rw

if [ "$RC" -ne 0 ]; then
    echo "ABORT: uninstall_hicar.sh failed (rc=$RC)"
    exit "$RC"
fi

echo "[USB UNINSTALL OK] VW_HiCar v2.0.13 removed (icon=$ICON_RESTORE; ICCOA/CarLife/CarPlay 100% preserved)"
exit 0
