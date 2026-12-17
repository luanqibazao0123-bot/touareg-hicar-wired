#!/bin/sh
# Touareg CR7 (MH2p_CN_VWG36_P2878 / QNX 6.6) HUAWEI HiCar Icon Uninstaller v1.0
#
# Incrementally restores ONLY the 11 MirrorLink icon blocks and MirrorLink UTF-16LE
# text offsets back to pristine OEM P2878, while preserving 100% of ICCOA CarLink
# icons & text (CarLife slot) and Apple CarPlay!
# Removes /mnt/app/eso/bin/apps/touareg_hicar/icon_on_mirrorlink so MirrorLinkHider
# hides the unused MirrorLink slot again.
#
# Options:
#   --no-reboot : Do not trigger gem-reset after rollback
#
# Pure POSIX QNX ksh/sh, pure Unix LF, zero /tmp usage, offline staging before RO->RW.

export PATH=/sbin:/usr/sbin:/bin:/usr/bin:/mnt/app/armle/sbin:/mnt/app/armle/usr/sbin:/mnt/app/armle/bin:/mnt/app/armle/usr/bin:$PATH
if [ -n "${HICAR_EXTRA_PATH:-}" ]; then
    export PATH="$HICAR_EXTRA_PATH:$PATH"
fi

case "$0" in
    */*) SRC_DIR="${0%/*}" ;;
    *)   SRC_DIR="." ;;
esac
SRC=$(cd "$SRC_DIR" && pwd)

SKIN_DIR="${HICAR_SKIN_DIR:-/mnt/app/eso/hmi/lsd/Resources/skin3}"
I18N_DIR="$SKIN_DIR/i18n"
HICAR_APP_DIR="${HICAR_APP_DIR:-/mnt/app/eso/bin/apps/touareg_hicar}"
ICON_FLAG="$HICAR_APP_DIR/icon_on_mirrorlink"

BACKUP_DIR="${HICAR_BACKUP_DIR:-/mnt/persist_new/backup}"
HICAR_BAK_DIR="$BACKUP_DIR/hicar_icon"
STAGE_DIR="$HICAR_BAK_DIR/.stage_uninstall"

MIN_APP_FREE_KB=51200
MIN_PERSIST_FREE_KB=51200

NO_REBOOT=0
for arg in "$@"; do
    case "$arg" in
        --no-reboot) NO_REBOOT=1 ;;
        -h|--help)
            echo "Usage: sh uninstall_hicar_icon.sh [--no-reboot]"
            exit 0
            ;;
        *)
            echo "ABORT: unknown option: $arg (supported: --no-reboot)"
            exit 1
            ;;
    esac
done

get_size() {
    ls -l "$1" 2>/dev/null | awk 'NR==1 {print $5+0}'
}

get_free_kb() {
    df -k "$1" 2>/dev/null | awk 'NF >= 4 && $4 ~ /^[0-9]+$/ { avail = $4 + 0 } END { if (avail != "") print avail }'
}

find_tool_file() {
    fname="$1"
    if [ -f "$HICAR_BAK_DIR/$fname" ] && [ -s "$HICAR_BAK_DIR/$fname" ]; then
        echo "$HICAR_BAK_DIR/$fname"
        return 0
    fi
    if [ -f "$SRC/$fname" ] && [ -s "$SRC/$fname" ]; then
        echo "$SRC/$fname"
        return 0
    fi
    return 1
}

cleanup_stage() {
    rm -rf "$STAGE_DIR" 2>/dev/null
}

echo "================================================================"
echo " Touareg CR7 (P2878) HUAWEI HiCar Icon Uninstaller v1.0"
echo " Scope: Restore MirrorLink slot to OEM ONLY (ICCOA 100% kept)"
echo "================================================================"

PATCHER=$(find_tool_file "hicar_skin_patcher")
OEM_ML_BLK=$(find_tool_file "oem_ml_blocks.bin")
RES_PATCH=$(find_tool_file "hicar_res_patches.bin")

if [ -z "$PATCHER" ] || [ ! -f "$PATCHER" ]; then
    echo "ABORT: missing hicar_skin_patcher (checked $HICAR_BAK_DIR and $SRC)"
    exit 1
fi
chmod 755 "$PATCHER" 2>/dev/null

if [ ! -f "$SKIN_DIR/images.mcf" ] || [ ! -s "$SKIN_DIR/images.mcf" ]; then
    echo "ABORT: live images.mcf missing: $SKIN_DIR/images.mcf"
    exit 1
fi

APP_FREE_KB=$(get_free_kb /mnt/app)
if [ -z "$APP_FREE_KB" ] || [ "$APP_FREE_KB" -lt "$MIN_APP_FREE_KB" ] 2>/dev/null; then
    echo "ABORT: insufficient free space on /mnt/app (${APP_FREE_KB:-unknown} KB < ${MIN_APP_FREE_KB} KB)"
    exit 1
fi

PERSIST_FREE_KB=$(get_free_kb /mnt/persist_new)
if [ -z "$PERSIST_FREE_KB" ] || [ "$PERSIST_FREE_KB" -lt "$MIN_PERSIST_FREE_KB" ] 2>/dev/null; then
    echo "ABORT: insufficient free space on /mnt/persist_new (${PERSIST_FREE_KB:-unknown} KB < ${MIN_PERSIST_FREE_KB} KB)"
    exit 1
fi
echo "[SPACE OK] /mnt/app=${APP_FREE_KB} KB, /mnt/persist_new=${PERSIST_FREE_KB} KB"

mkdir -p "$HICAR_BAK_DIR" 2>/dev/null
if [ ! -d "$HICAR_BAK_DIR" ]; then
    mount -uw /mnt/persist_new 2>/dev/null
    mkdir -p "$HICAR_BAK_DIR" || { echo "ABORT: cannot create $HICAR_BAK_DIR"; exit 1; }
fi

cleanup_stage
mkdir -p "$STAGE_DIR" || { echo "ABORT: cannot create $STAGE_DIR"; exit 1; }

# Stage executable onto native QNX6FS so USB FAT32 execution always works
RUN_PATCHER="$STAGE_DIR/hicar_skin_patcher"
if ! cp "$PATCHER" "$RUN_PATCHER"; then
    cleanup_stage
    echo "ABORT: failed staging hicar_skin_patcher"
    exit 1
fi
chmod 755 "$RUN_PATCHER" 2>/dev/null
if ! "$RUN_PATCHER" --version >/dev/null 2>&1; then
    cleanup_stage
    echo "ABORT: $RUN_PATCHER failed to execute"
    exit 1
fi

# Fallback: if oem_ml_blocks.bin was deleted, dynamically extract OEM MirrorLink blocks from images.mcf.orig!
if [ -z "$OEM_ML_BLK" ] || [ ! -f "$OEM_ML_BLK" ]; then
    if [ -f "$BACKUP_DIR/images.mcf.orig" ] && [ -s "$BACKUP_DIR/images.mcf.orig" ]; then
        OEM_ML_BLK="$STAGE_DIR/oem_ml_extracted.bin"
        echo "[FALLBACK] Extracting OEM MirrorLink blocks from $BACKUP_DIR/images.mcf.orig..."
        if ! "$RUN_PATCHER" extract-mcf "$BACKUP_DIR/images.mcf.orig" "$OEM_ML_BLK"; then
            cleanup_stage
            echo "ABORT: failed extracting OEM MirrorLink blocks from images.mcf.orig"
            exit 1
        fi
    else
        cleanup_stage
        echo "ABORT: missing oem_ml_blocks.bin and $BACKUP_DIR/images.mcf.orig"
        exit 1
    fi
fi

echo "[STAGE] Incrementally restoring 11 MirrorLink blocks to OEM (preserving ICCOA CarLink & CarPlay)..."
if ! "$RUN_PATCHER" apply-mcf "$SKIN_DIR/images.mcf" "$OEM_ML_BLK" "$STAGE_DIR/images.mcf.new"; then
    cleanup_stage
    echo "ABORT: incremental MirrorLink restore failed (/mnt/app was NOT modified!)"
    exit 1
fi

STAGED_LANGS=""
if [ -n "$RES_PATCH" ] && [ -f "$RES_PATCH" ]; then
    for rname in zh_CN.res en_US.res default.res zh_HK.res zh_TW.res; do
        if [ -f "$I18N_DIR/$rname" ] && [ -s "$I18N_DIR/$rname" ]; then
            if ! "$RUN_PATCHER" restore-res "$I18N_DIR/$rname" "$RES_PATCH" "$rname" "$STAGE_DIR/$rname.new"; then
                cleanup_stage
                echo "ABORT: incremental i18n restore failed on $rname (/mnt/app was NOT modified!)"
                exit 1
            fi
            STAGED_LANGS="$STAGED_LANGS $rname"
        fi
    done
fi
sync

mount -uw /mnt/app || { cleanup_stage; echo "ABORT: mount -uw /mnt/app failed"; exit 1; }

restore_atomic() {
    src_f="$1"
    dst_f="$2"
    want_s=$(get_size "$src_f")
    if ! cp "$src_f" "$dst_f.new"; then
        rm -f "$dst_f.new"
        sync
        mount -ur /mnt/app 2>/dev/null
        cleanup_stage
        echo "ABORT: copy failed while restoring $dst_f; /mnt/app remounted RO"
        exit 1
    fi
    chmod 644 "$dst_f.new" 2>/dev/null
    if ! mv -f "$dst_f.new" "$dst_f"; then
        rm -f "$dst_f.new"
        sync
        mount -ur /mnt/app 2>/dev/null
        cleanup_stage
        echo "ABORT: atomic mv failed while restoring $dst_f; /mnt/app remounted RO"
        exit 1
    fi
    got_s=$(get_size "$dst_f")
    if [ "$got_s" != "$want_s" ]; then
        sync
        mount -ur /mnt/app 2>/dev/null
        cleanup_stage
        echo "ABORT: restore size mismatch on $dst_f ($got_s != $want_s)"
        exit 1
    fi
    echo "[RESTORED] $dst_f ($got_s B)"
}

restore_atomic "$STAGE_DIR/images.mcf.new" "$SKIN_DIR/images.mcf"
for rname in $STAGED_LANGS; do
    restore_atomic "$STAGE_DIR/$rname.new" "$I18N_DIR/$rname"
done

if [ -f "$ICON_FLAG" ]; then
    rm -f "$ICON_FLAG"
    echo "[FLAG REMOVED] $ICON_FLAG (MirrorLinkHider will hide OEM MirrorLink slot again)"
else
    echo "[FLAG OK] $ICON_FLAG already absent"
fi

sync && mount -ur /mnt/app 2>/dev/null
cleanup_stage

echo "================================================================"
echo " HICAR_ICON_UNINSTALL_OK: MirrorLink slot restored to OEM!"
echo " - ICCOA CarLink icons & text : 100% PRESERVED untouched"
echo " - Apple CarPlay icons & text : 100% PRESERVED untouched"
echo " - icon_on_mirrorlink flag    : REMOVED"
echo "================================================================"

if [ "$NO_REBOOT" = "0" ]; then
    echo "Rebooting head unit in 3 seconds (pass --no-reboot to skip)..."
    sleep 3
    echo gem-reset > /dev/ooc/system
fi
