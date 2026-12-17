#!/bin/ksh
# Touareg CR7 (MH2p / QNX 6.6) Huawei HiCar v2.0.0 - ModKit USB Update Uninstaller
# Automatically executed by modkit_install.sh when Mods/VW_HiCar/uninstall.txt exists.
# Coexistence-safe: removes ONLY Huawei/Honor rules (0x12d1:*, 0x339b:*) if ICCOA coexists,
# surgically removes VWHicarBridge OSGi slot, removes VWHicarBridge.jar, touareg_hicard,
# and /mnt/ota/modkit/Mods/VW_HiCar.
# Optional: create Mods/VW_HiCar/purge_keys.txt to also delete /mnt/persist_new/vw_hicar.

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
MOD_ROOT_DIR=$(cd "$UPDATE_DIR/.." 2>/dev/null && pwd)

echo "================================================================"
echo " Touareg Huawei HiCar v2.0.0 - ModKit USB Uninstaller"
echo " RELEASE_VERSION : ${RELEASE_VERSION:-unknown}"
echo " OEM / REGION    : ${OEM:-unknown} / ${REGION:-unknown}"
echo "================================================================"

ensure_modkit_rw() {
    sync
    mount -uw /mnt/app 2>/dev/null
    mount -uw /mnt/ota 2>/dev/null
}

# Safety gate: refuse non-VW head units (Audi / Porsche / Lamborghini)
if [ -n "$OEM" ] && [ "$OEM" != "VW" ]; then
    echo "ABORT: unsupported OEM=$OEM (this package is built for VW Touareg CR7 MH2p only)"
    ensure_modkit_rw
    exit 1
fi

if [ ! -f "$PAYLOAD_DIR/uninstall_hicar.sh" ]; then
    echo "ABORT: missing $PAYLOAD_DIR/uninstall_hicar.sh"
    ensure_modkit_rw
    exit 1
fi

# Mount /mnt/app if needed
if [ ! -e "/mnt/app/eso" ]; then
    mkdir -p /mnt/app 2>/dev/null
    mount -t qnx6 /dev/mnanda0t177.1 /mnt/app 2>/dev/null
fi
mount -uw /mnt/app 2>/dev/null

# Mount /mnt/system (/dev/fs0p1) if not yet mounted
if [ ! -e "/mnt/system/etc/eso/production/smartphone_integrator.json" ]; then
    mkdir -p /mnt/system 2>/dev/null
    mount -o noatime,nosuid,noexec /dev/fs0p1 /mnt/system 2>/dev/null \
        || mount -t qnx6 -o noatime,nosuid,noexec /dev/fs0p1 /mnt/system 2>/dev/null
fi

# Mount /mnt/ota RW so ModKit Persist hook is cleanly deleted
if [ ! -e "/mnt/ota" ]; then
    mkdir -p /mnt/ota 2>/dev/null
    mount -t qnx6 /dev/mnanda0t177.16 /mnt/ota 2>/dev/null
fi
mount -uw /mnt/ota 2>/dev/null
mkdir -p /mnt/ota/modkit/Mods 2>/dev/null

EXTRA_ARGS=""
if [ -f "$MOD_ROOT_DIR/purge_keys.txt" ]; then
    EXTRA_ARGS="--purge-keys"
    echo "[OPT] purge_keys.txt detected -> will also remove /mnt/persist_new/vw_hicar"
fi

# Run safe uninstaller with --no-reboot (SWDL/ModKit handles final reboot)
sh "$PAYLOAD_DIR/uninstall_hicar.sh" --no-reboot $EXTRA_ARGS
RC=$?

# Belt-and-suspenders: ensure Persist folder is gone
rm -rf /mnt/ota/modkit/Mods/VW_HiCar 2>/dev/null

# CRITICAL: uninstall_hicar.sh remounts /mnt/app RO; unconditionally restore RW immediately so
# modkit_install.sh completes without Read-only file system errors!
ensure_modkit_rw

if [ "$RC" -ne 0 ]; then
    echo "ABORT: uninstall_hicar.sh exited with code $RC"
    exit "$RC"
fi

echo "[USB UNINSTALL OK] VW_HiCar v2.0.0 cleanly removed; handing back to ModKit"
exit 0
