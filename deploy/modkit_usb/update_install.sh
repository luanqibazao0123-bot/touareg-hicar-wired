#!/bin/ksh
# Touareg CR7 (MH2p / QNX 6.6) Huawei HiCar v2.0.0 - ModKit USB Update Installer
# Runs during MH2p_SD_ModKit SWDL update stage (ksh "$dir/Update/install.sh").
# Strict QNX 6.6 / ModKit safety rules:
#   1. Pure POSIX QNX ksh only, Unix LF, zero bashisms, zero /tmp subdirectories.
#   2. Validates OEM=VW (refuses non-VW head units).
#   3. Actively mounts /mnt/system (/dev/fs0p1), /mnt/app, /mnt/ota and pre-creates /mnt/ota/modkit/Mods.
#   4. Never triggers gem-reset mid-SWDL (passes --no-reboot to install_hicar.sh).
#   5. Unconditionally ensures /mnt/app and /mnt/ota remain mounted RW on return so
#      modkit_install.sh can finish patching servicemgrmibhigh and Persist hooks.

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

echo "================================================================"
echo " Touareg Huawei HiCar v2.0.0 - ModKit USB Installer"
echo " RELEASE_VERSION : ${RELEASE_VERSION:-unknown}"
echo " OEM / REGION    : ${OEM:-unknown} / ${REGION:-unknown}"
echo " TYPE / SW_VER   : ${TYPE:-unknown} / ${RELEASE_TYPE:-}${SOFTWARE_VERSION:-unknown}"
echo " MOD_PATH        : ${MOD_PATH:-$UPDATE_DIR}"
echo " MEDIA_PATH      : ${MEDIA_PATH:-unknown}"
echo "================================================================"

# Ensure /mnt/app and /mnt/ota stay RW before any return/exit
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

# Verify payload presence
if [ ! -f "$PAYLOAD_DIR/install_hicar.sh" ] || [ ! -f "$PAYLOAD_DIR/VWHicarBridge.jar" ] || [ ! -f "$PAYLOAD_DIR/touareg_hicard" ]; then
    echo "ABORT: missing HiCar payload files in $PAYLOAD_DIR"
    ensure_modkit_rw
    exit 1
fi

# Mount /mnt/app if not yet mounted
if [ ! -e "/mnt/app/eso" ]; then
    mkdir -p /mnt/app 2>/dev/null
    mount -t qnx6 /dev/mnanda0t177.1 /mnt/app 2>/dev/null
fi
mount -uw /mnt/app 2>/dev/null

# Mount /mnt/system (/dev/fs0p1) if not mounted in SWDL update environment
if [ ! -e "/mnt/system/etc/eso/production/smartphone_integrator.json" ]; then
    mkdir -p /mnt/system 2>/dev/null
    mount -o noatime,nosuid,noexec /dev/fs0p1 /mnt/system 2>/dev/null \
        || mount -t qnx6 -o noatime,nosuid,noexec /dev/fs0p1 /mnt/system 2>/dev/null
fi

if [ ! -f "/mnt/system/etc/eso/production/smartphone_integrator.json" ]; then
    echo "ABORT: /mnt/system/etc/eso/production/smartphone_integrator.json not found after mount"
    ensure_modkit_rw
    exit 1
fi

# Mount /mnt/ota and pre-create ModKit Mods root so install_hicar.sh installs Persist cleanly on stock cars
if [ ! -e "/mnt/ota" ]; then
    mkdir -p /mnt/ota 2>/dev/null
    mount -t qnx6 /dev/mnanda0t177.16 /mnt/ota 2>/dev/null
fi
mount -uw /mnt/ota 2>/dev/null
mkdir -p /mnt/ota/modkit/Mods 2>/dev/null

# Run main safe installer with --no-reboot (SWDL/ModKit handles final reboot)
sh "$PAYLOAD_DIR/install_hicar.sh" --no-reboot
RC=$?

# CRITICAL: install_hicar.sh remounts /mnt/app RO; unconditionally restore RW immediately so
# modkit_install.sh can patch /mnt/app/eso/bin/servicemgrmibhigh and finish cleanly!
ensure_modkit_rw

if [ "$RC" -ne 0 ]; then
    echo "ABORT: install_hicar.sh exited with code $RC"
    exit "$RC"
fi

echo "[USB INSTALL OK] VW_HiCar v2.0.0 installed; handing back to ModKit"
exit 0
