#!/bin/ksh
# Touareg CR7 (MH2p / QNX 6.6) Huawei HiCar v2.0.14 - ModKit USB Update Installer
# Based on v2.0.12 + Style 1 HD Monochrome Icon v1.1 (MirrorLink slot ONLY; ICCOA/CarLife/CarPlay UNTOUCHED).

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

APP_ROOT="${HICAR20_APP_ROOT:-${HICAR_APP_ROOT:-/mnt/app}}"
SYS_ROOT="${HICAR20_SYS_ROOT:-${HICAR_SYS_ROOT:-/mnt/system}}"
PERSIST_ROOT="${HICAR20_PERSIST_ROOT:-${HICAR_PERSIST_ROOT:-/mnt/persist_new}}"
OTA_ROOT="${HICAR20_OTA_ROOT:-${HICAR_OTA_ROOT:-/mnt/ota}}"
TMP_ROOT="${HICAR20_TMP_ROOT:-${HICAR_TMP_ROOT:-/tmp}}"
SKIP_MOUNT="${HICAR20_SKIP_MOUNT:-${HICAR_SKIP_MOUNT:-0}}"
SKIP_RESTART="${HICAR20_SKIP_RESTART:-${HICAR_SKIP_RESTART:-0}}"
SKIP_EXEC="${HICAR20_SKIP_EXEC:-${HICAR_SKIP_EXEC:-0}}"

echo "================================================================"
echo " Touareg Huawei HiCar v2.0.14 - ModKit USB Installer"
echo " RELEASE_VERSION : ${RELEASE_VERSION:-unknown}"
echo " OEM / REGION    : ${OEM:-unknown} / ${REGION:-unknown}"
echo " SCOPE           : v2.0.12 base + Style 1 HD HiCar icon v1.1"
echo "                   (ICCOA / CarLife / CarPlay 100% UNTOUCHED)"
echo "================================================================"

ensure_modkit_rw() {
    if [ "$SKIP_MOUNT" != "1" ]; then
        sync
        mount -uw "$APP_ROOT" 2>/dev/null
        mount -uw "$OTA_ROOT" 2>/dev/null
    fi
}

if [ -n "$OEM" ] && [ "$OEM" != "VW" ]; then
    echo "ABORT: unsupported OEM=$OEM (VW Touareg CR7 MH2p only)"
    ensure_modkit_rw
    exit 1
fi

if [ ! -f "$PAYLOAD_DIR/install_hicar.sh" ] || [ ! -f "$PAYLOAD_DIR/VWHicarBridge.jar" ] || [ ! -f "$PAYLOAD_DIR/touareg_hicard" ]; then
    echo "ABORT: missing HiCar payload files in $PAYLOAD_DIR"
    ensure_modkit_rw
    exit 1
fi

if [ "$SKIP_MOUNT" != "1" ]; then
    if [ ! -e "$APP_ROOT/eso" ]; then
        mkdir -p "$APP_ROOT" 2>/dev/null
        mount -t qnx6 /dev/mnanda0t177.1 "$APP_ROOT" 2>/dev/null
    fi
    mount -uw "$APP_ROOT" 2>/dev/null

    if [ ! -e "$SYS_ROOT/etc/eso/production/smartphone_integrator.json" ]; then
        mkdir -p "$SYS_ROOT" 2>/dev/null
        mount -o noatime,nosuid,noexec /dev/fs0p1 "$SYS_ROOT" 2>/dev/null \
            || mount -t qnx6 -o noatime,nosuid,noexec /dev/fs0p1 "$SYS_ROOT" 2>/dev/null
    fi

    if [ ! -e "$OTA_ROOT" ]; then
        mkdir -p "$OTA_ROOT" 2>/dev/null
        mount -t qnx6 /dev/mnanda0t177.16 "$OTA_ROOT" 2>/dev/null
    fi
    mount -uw "$OTA_ROOT" 2>/dev/null
    mkdir -p "$OTA_ROOT/modkit/Mods" 2>/dev/null
fi

if [ ! -f "$SYS_ROOT/etc/eso/production/smartphone_integrator.json" ]; then
    echo "ABORT: smartphone_integrator.json not found"
    ensure_modkit_rw
    exit 1
fi

HICAR20_APP_ROOT="$APP_ROOT" HICAR20_SYS_ROOT="$SYS_ROOT" HICAR20_PERSIST_ROOT="$PERSIST_ROOT" \
HICAR20_OTA_ROOT="$OTA_ROOT" HICAR20_TMP_ROOT="$TMP_ROOT" HICAR20_SKIP_MOUNT="$SKIP_MOUNT" \
HICAR20_SKIP_RESTART="$SKIP_RESTART" HICAR20_SKIP_EXEC="$SKIP_EXEC" \
sh "$PAYLOAD_DIR/install_hicar.sh" --no-reboot
RC=$?
if [ "$RC" -ne 0 ]; then
    echo "ABORT: install_hicar.sh failed (rc=$RC)"
    ensure_modkit_rw
    exit "$RC"
fi

ICON_STATUS="skipped_missing"
if [ -f "$SKIN_DIR/install_hicar_icon.sh" ]; then
    echo "--- Step 2: Installing Style 1 HD HUAWEI HiCar Icon (MirrorLink slot ONLY) ---"
    HICAR_APP_ROOT="$APP_ROOT" \
    HICAR_SKIN_DIR="$APP_ROOT/eso/hmi/lsd/Resources/skin3" \
    HICAR_APP_DIR="$APP_ROOT/eso/bin/apps/touareg_hicar" \
    HICAR_BACKUP_DIR="$PERSIST_ROOT/backup" \
    HICAR_TMP_ROOT="$TMP_ROOT" \
    HICAR_SKIP_MOUNT="$SKIP_MOUNT" \
    sh "$SKIN_DIR/install_hicar_icon.sh" --no-reboot
    IRC=$?
    if [ "$IRC" -eq 0 ]; then
        ICON_STATUS="installed_style1_hd_v1.1"
    else
        ICON_STATUS="warn_skipped (rc=$IRC; HiCar core intact)"
        echo "[WARN] HD icon patch returned rc=$IRC; HiCar v2.0.14 core remains intact and functional!"
    fi
fi

ensure_modkit_rw

echo "[USB INSTALL OK] VW_HiCar v2.0.14 (icon=$ICON_STATUS)"
exit 0
