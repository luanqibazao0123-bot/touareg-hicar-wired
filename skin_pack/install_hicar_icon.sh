#!/bin/sh
# Touareg CR7 (MH2p_CN_VWG36_P2878 / QNX 6.6) HUAWEI HiCar Incremental Skin Installer v1.0
#
# Incrementally injects HUAWEI HiCar onto the unused MirrorLink slot (Slot 3)
# directly on top of the head unit's LIVE skin3 assets:
#   - images.mcf : Replaces ONLY the 11 MirrorLink-exclusive physical MCF IDs
#                  (1492, 2269, 2273, 2397, 2401, 2402, 2652, 2674, 2675, 2933, 2934).
#                  All other 3,430 blocks (including ICCOA CarLink's 11 CarLife blocks,
#                  Apple CarPlay's 14 blocks, Android Auto's 12 blocks, and logo-free
#                  glow rings 2932/2673) are streamed 100% byte-for-byte UNTOUCHED!
#   - i18n/*.res : Equal-length incremental UTF-16LE replacement of MirrorLink strings
#                  only (48 edits across zh_CN/en_US/default/zh_HK/zh_TW, 0 size change,
#                  0 overlap with ICCOA CarLink / CarPlay / Android Auto text).
#   - Flag file  : Writes /mnt/app/eso/bin/apps/touareg_hicar/icon_on_mirrorlink so
#                  both VWICCOABridge (v1.9.3+) and VWHicarBridge (v1.1.0+) unhide the
#                  MirrorLink/HiCar slot -> CarPlay + ICCOA CarLink + HUAWEI HiCar!
#
# Options:
#   --no-reboot   : Do not trigger gem-reset after installation
#   --icons-only  : Patch ONLY images.mcf icons (preserve/restore OEM MirrorLink text)
#
# Safety guarantees:
#   - Verifies exact FILE_SIZES manifest before touching anything.
#   - Performs ALL patching & full 3,441-block 5x CRC32 verification on RW
#     /mnt/persist_new WHILE /mnt/app IS STILL MOUNTED READ-ONLY.
#   - Preserves existing /mnt/persist_new/backup/*.orig pristine OEM backups (NEVER overwrites).
#   - Mounts /mnt/app RW only for atomic .new + mv + flag creation, then sync && mount -ur RO.
#   - Pure POSIX QNX ksh/sh, pure Unix LF, zero /tmp usage.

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
LEGACY_BACKUP_DIR="${HICAR_LEGACY_BACKUP_DIR:-/mnt/ota/backup_skin3_orig}"
HICAR_BAK_DIR="$BACKUP_DIR/hicar_icon"
STAGE_DIR="$HICAR_BAK_DIR/.stage"

MIN_APP_FREE_KB=51200
MIN_PERSIST_FREE_KB=61440

NO_REBOOT=0
ICONS_ONLY=0
for arg in "$@"; do
    case "$arg" in
        --no-reboot)  NO_REBOOT=1 ;;
        --icons-only) ICONS_ONLY=1 ;;
        -h|--help)
            echo "Usage: sh install_hicar_icon.sh [--no-reboot] [--icons-only]"
            exit 0
            ;;
        *)
            echo "ABORT: unknown option: $arg (supported: --no-reboot, --icons-only)"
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

cleanup_stage() {
    rm -rf "$STAGE_DIR" 2>/dev/null
}

MODE_LABEL="FULL (11 MirrorLink->HiCar icons + 5-lang incremental i18n)"
if [ "$ICONS_ONLY" = "1" ]; then
    MODE_LABEL="ICONS-ONLY (11 MirrorLink->HiCar icons, OEM MirrorLink text preserved)"
fi

echo "================================================================"
echo " Touareg CR7 (P2878) HUAWEI HiCar Incremental Icon Installer v1.0"
echo " Mode       : $MODE_LABEL"
echo " Source dir : $SRC"
echo " Backup dir : $HICAR_BAK_DIR"
echo "================================================================"

PATCHER="$SRC/hicar_skin_patcher"
HICAR_BLK="$SRC/hicar_mcf_blocks.bin"
OEM_ML_BLK="$SRC/oem_ml_blocks.bin"
RES_PATCH="$SRC/hicar_res_patches.bin"

# 1. Verify FILE_SIZES manifest (blocks truncated SSH/USB transfers)
if [ -f "$SRC/FILE_SIZES" ]; then
    MANIFEST_COUNT=0
    while read -r exp_sz rel_path; do
        [ -z "$exp_sz" ] && continue
        case "$exp_sz" in
            \#*) continue ;;
        esac
        chk_f="$SRC/$rel_path"
        if [ ! -f "$chk_f" ]; then
            echo "ABORT: manifest file missing: $chk_f"
            exit 1
        fi
        act_sz=$(get_size "$chk_f")
        if [ "$act_sz" != "$exp_sz" ]; then
            echo "ABORT: FILE_SIZES mismatch on $rel_path (got=$act_sz B, expected=$exp_sz B)"
            exit 1
        fi
        MANIFEST_COUNT=$((MANIFEST_COUNT + 1))
    done < "$SRC/FILE_SIZES"
    if [ "$MANIFEST_COUNT" -lt 4 ]; then
        echo "ABORT: FILE_SIZES manifest incomplete ($MANIFEST_COUNT entries)"
        exit 1
    fi
    echo "[MANIFEST OK] FILE_SIZES exact byte match verified ($MANIFEST_COUNT files)"
fi

for req in "$PATCHER" "$HICAR_BLK" "$OEM_ML_BLK" "$RES_PATCH"; do
    if [ ! -f "$req" ] || [ ! -s "$req" ]; then
        echo "ABORT: missing required package file: $req"
        exit 1
    fi
done

if [ ! -f "$SKIN_DIR/images.mcf" ] || [ ! -s "$SKIN_DIR/images.mcf" ]; then
    echo "ABORT: live skin3 images.mcf missing: $SKIN_DIR/images.mcf"
    exit 1
fi

for target_f in "$I18N_DIR/zh_CN.res" "$I18N_DIR/en_US.res" "$I18N_DIR/default.res"; do
    if [ ! -f "$target_f" ] || [ ! -s "$target_f" ]; then
        echo "ABORT: live skin3 i18n file missing: $target_f"
        exit 1
    fi
done

# 2. Check QNX df -k free space on /mnt/app and /mnt/persist_new
APP_FREE_KB=$(get_free_kb /mnt/app)
if [ -z "$APP_FREE_KB" ] || [ "$APP_FREE_KB" -lt "$MIN_APP_FREE_KB" ] 2>/dev/null; then
    echo "ABORT: insufficient free space on /mnt/app (${APP_FREE_KB:-unknown} KB < ${MIN_APP_FREE_KB} KB)"
    exit 1
fi
echo "[SPACE OK] /mnt/app free=${APP_FREE_KB} KB (>= ${MIN_APP_FREE_KB} KB)"

NEED_ORIG_MCF=0
if [ ! -f "$BACKUP_DIR/images.mcf.orig" ] || [ ! -s "$BACKUP_DIR/images.mcf.orig" ]; then
    NEED_ORIG_MCF=1
fi
REQ_PERSIST_KB=$MIN_PERSIST_FREE_KB
if [ "$NEED_ORIG_MCF" = "1" ]; then
    REQ_PERSIST_KB=102400
fi

PERSIST_FREE_KB=$(get_free_kb /mnt/persist_new)
if [ -z "$PERSIST_FREE_KB" ] || [ "$PERSIST_FREE_KB" -lt "$REQ_PERSIST_KB" ] 2>/dev/null; then
    echo "ABORT: insufficient free space on /mnt/persist_new (${PERSIST_FREE_KB:-unknown} KB < ${REQ_PERSIST_KB} KB)"
    exit 1
fi
echo "[SPACE OK] /mnt/persist_new free=${PERSIST_FREE_KB} KB (>= ${REQ_PERSIST_KB} KB)"

# 3. Prepare persistent backup dir & stage executable patcher onto native QNX6FS
#    (handles FAT32/exFAT USB installs where $SRC cannot hold POSIX execute bits!)
mkdir -p "$BACKUP_DIR" "$HICAR_BAK_DIR" 2>/dev/null
if [ ! -d "$HICAR_BAK_DIR" ]; then
    mount -uw /mnt/persist_new 2>/dev/null
    mkdir -p "$BACKUP_DIR" "$HICAR_BAK_DIR" || { echo "ABORT: cannot create $HICAR_BAK_DIR"; exit 1; }
fi

RUN_PATCHER="$HICAR_BAK_DIR/hicar_skin_patcher"
if ! cp "$PATCHER" "$RUN_PATCHER.new"; then
    rm -f "$RUN_PATCHER.new"
    echo "ABORT: failed staging hicar_skin_patcher to $HICAR_BAK_DIR"
    exit 1
fi
chmod 755 "$RUN_PATCHER.new" 2>/dev/null
mv -f "$RUN_PATCHER.new" "$RUN_PATCHER" || { rm -f "$RUN_PATCHER.new"; echo "ABORT: failed finalizing $RUN_PATCHER"; exit 1; }
chmod 755 "$RUN_PATCHER" 2>/dev/null

if ! "$RUN_PATCHER" --version >/dev/null 2>&1; then
    echo "ABORT: $RUN_PATCHER failed to execute on this QNX head unit"
    exit 1
fi
echo "[TOOL OK] $("$RUN_PATCHER" --version)"

# 4. Verify live images.mcf integrity BEFORE creating backups or modifying anything
echo "[VERIFY] Auditing live $SKIN_DIR/images.mcf (3,441 blocks, 5x CRC32)..."
if ! "$RUN_PATCHER" verify-mcf "$SKIN_DIR/images.mcf"; then
    echo "ABORT: live images.mcf failed integrity audit; refusing to patch"
    exit 1
fi

backup_orig_once() {
    bname="$1"
    cur_f="$2"
    orig_f="$BACKUP_DIR/$bname.orig"
    if [ -f "$orig_f" ] && [ -s "$orig_f" ]; then
        echo "[BACKUP] Preserving existing pristine backup $orig_f"
        return 0
    fi
    src_f="$cur_f"
    src_note="on-car"
    if [ -f "$LEGACY_BACKUP_DIR/$bname" ] && [ -s "$LEGACY_BACKUP_DIR/$bname" ]; then
        src_f="$LEGACY_BACKUP_DIR/$bname"
        src_note="legacy OEM backup"
    fi
    want_s=$(get_size "$src_f")
    if ! cp "$src_f" "$orig_f.new"; then
        rm -f "$orig_f.new"
        echo "ABORT: failed copying $src_f -> $orig_f.new"
        exit 1
    fi
    chmod 644 "$orig_f.new" 2>/dev/null
    mv -f "$orig_f.new" "$orig_f" || { rm -f "$orig_f.new"; echo "ABORT: failed finalizing $orig_f"; exit 1; }
    got_s=$(get_size "$orig_f")
    if [ "$got_s" != "$want_s" ]; then
        rm -f "$orig_f"
        echo "ABORT: backup size mismatch on $orig_f ($got_s != $want_s)"
        exit 1
    fi
    echo "[BACKUP] Saved first-time backup ($src_note) -> $orig_f ($got_s B)"
}

backup_orig_once "images.mcf" "$SKIN_DIR/images.mcf"
backup_orig_once "zh_CN.res"   "$I18N_DIR/zh_CN.res"
backup_orig_once "en_US.res"   "$I18N_DIR/en_US.res"
backup_orig_once "default.res" "$I18N_DIR/default.res"
[ -f "$I18N_DIR/zh_HK.res" ] && backup_orig_once "zh_HK.res" "$I18N_DIR/zh_HK.res"
[ -f "$I18N_DIR/zh_TW.res" ] && backup_orig_once "zh_TW.res" "$I18N_DIR/zh_TW.res"

# Save pristine OEM MirrorLink 11-block bundle for ICCOA-safe uninstall (first-time only)
if [ ! -f "$HICAR_BAK_DIR/oem_ml_blocks.bin" ] || [ ! -s "$HICAR_BAK_DIR/oem_ml_blocks.bin" ]; then
    if ! cp "$OEM_ML_BLK" "$HICAR_BAK_DIR/oem_ml_blocks.bin.new"; then
        rm -f "$HICAR_BAK_DIR/oem_ml_blocks.bin.new"
        echo "ABORT: failed saving OEM MirrorLink block backup"
        exit 1
    fi
    chmod 644 "$HICAR_BAK_DIR/oem_ml_blocks.bin.new" 2>/dev/null
    mv -f "$HICAR_BAK_DIR/oem_ml_blocks.bin.new" "$HICAR_BAK_DIR/oem_ml_blocks.bin" || exit 1
    echo "[BACKUP] Saved pristine OEM MirrorLink 11-block bundle -> $HICAR_BAK_DIR/oem_ml_blocks.bin"
else
    echo "[BACKUP] Preserving existing $HICAR_BAK_DIR/oem_ml_blocks.bin"
fi

# Refresh offline uninstaller toolkit in $HICAR_BAK_DIR
for pair in \
    "$RES_PATCH:hicar_res_patches.bin:644" \
    "$SRC/uninstall_hicar_icon.sh:uninstall_hicar_icon.sh:755"; do
    s_f="${pair%%:*}"
    rest="${pair#*:}"
    d_n="${rest%%:*}"
    d_m="${rest#*:}"
    if [ -f "$s_f" ]; then
        if cp "$s_f" "$HICAR_BAK_DIR/$d_n.new"; then
            chmod "$d_m" "$HICAR_BAK_DIR/$d_n.new" 2>/dev/null
            mv -f "$HICAR_BAK_DIR/$d_n.new" "$HICAR_BAK_DIR/$d_n"
        else
            rm -f "$HICAR_BAK_DIR/$d_n.new"
        fi
    fi
done

# 5. Stage incremental patches OFFLINE on RW /mnt/persist_new while /mnt/app is still RO!
cleanup_stage
mkdir -p "$STAGE_DIR" || { echo "ABORT: cannot create stage dir $STAGE_DIR"; exit 1; }

echo "[STAGE] Incrementally patching live images.mcf (11 MirrorLink slots only; ICCOA/CarPlay untouched)..."
if ! "$RUN_PATCHER" apply-mcf "$SKIN_DIR/images.mcf" "$HICAR_BLK" "$STAGE_DIR/images.mcf.new"; then
    cleanup_stage
    echo "ABORT: incremental images.mcf patch failed (/mnt/app was NOT modified!)"
    exit 1
fi

RES_CMD="apply-res"
if [ "$ICONS_ONLY" = "1" ]; then
    RES_CMD="restore-res"
fi

STAGED_LANGS=""
for rname in zh_CN.res en_US.res default.res zh_HK.res zh_TW.res; do
    if [ -f "$I18N_DIR/$rname" ] && [ -s "$I18N_DIR/$rname" ]; then
        if ! "$RUN_PATCHER" "$RES_CMD" "$I18N_DIR/$rname" "$RES_PATCH" "$rname" "$STAGE_DIR/$rname.new"; then
            cleanup_stage
            echo "ABORT: incremental i18n $RES_CMD failed on $rname (/mnt/app was NOT modified!)"
            exit 1
        fi
        STAGED_LANGS="$STAGED_LANGS $rname"
    fi
done
sync

# 6. Mount /mnt/app RW for minimal atomic swap + icon_on_mirrorlink flag creation
mount -uw /mnt/app || { cleanup_stage; echo "ABORT: mount -uw /mnt/app failed"; exit 1; }

install_atomic() {
    src_f="$1"
    dst_f="$2"
    label="$3"
    want_s=$(get_size "$src_f")
    if ! cp "$src_f" "$dst_f.new"; then
        rm -f "$dst_f.new"
        sync
        mount -ur /mnt/app 2>/dev/null
        cleanup_stage
        echo "ABORT: copy failed for $dst_f; /mnt/app remounted RO"
        exit 1
    fi
    chmod 644 "$dst_f.new" 2>/dev/null
    if ! mv -f "$dst_f.new" "$dst_f"; then
        rm -f "$dst_f.new"
        sync
        mount -ur /mnt/app 2>/dev/null
        cleanup_stage
        echo "ABORT: atomic mv failed for $dst_f; /mnt/app remounted RO"
        exit 1
    fi
    got_s=$(get_size "$dst_f")
    if [ "$got_s" != "$want_s" ]; then
        sync
        mount -ur /mnt/app 2>/dev/null
        cleanup_stage
        echo "ABORT: size mismatch after install on $dst_f ($got_s != $want_s)"
        exit 1
    fi
    echo "[$label] $dst_f ($got_s B)"
}

install_atomic "$STAGE_DIR/images.mcf.new" "$SKIN_DIR/images.mcf" "INSTALLED"
for rname in $STAGED_LANGS; do
    lbl="INSTALLED"
    [ "$ICONS_ONLY" = "1" ] && lbl="OEM-ML-TEXT"
    install_atomic "$STAGE_DIR/$rname.new" "$I18N_DIR/$rname" "$lbl"
done

# Write icon_on_mirrorlink flag so VWICCOABridge & VWHicarBridge automatically unhide Slot 3
mkdir -p "$HICAR_APP_DIR" 2>/dev/null
echo "slot=mirrorlink version=1.0" > "$ICON_FLAG.new"
if [ ! -s "$ICON_FLAG.new" ]; then
    rm -f "$ICON_FLAG.new"
    sync
    mount -ur /mnt/app 2>/dev/null
    cleanup_stage
    echo "ABORT: failed writing $ICON_FLAG"
    exit 1
fi
chmod 644 "$ICON_FLAG.new" 2>/dev/null
mv -f "$ICON_FLAG.new" "$ICON_FLAG"
echo "[FLAG OK] $ICON_FLAG (MirrorLinkHider auto-unhide enabled for CarPlay + ICCOA + HiCar)"

sync && mount -ur /mnt/app 2>/dev/null
cleanup_stage

echo "================================================================"
echo " HICAR_ICON_INSTALL_OK: HUAWEI HiCar icon installed on MirrorLink slot!"
echo " - Mode      : $MODE_LABEL"
echo " - Icons     : 11/11 MirrorLink logo MCF IDs -> HUAWEI HiCar (3,430 other blocks 0B changed)"
echo " - Coexist   : Apple CarPlay (14) + ICCOA CarLink (11) 100% preserved"
echo " - Unhide    : $ICON_FLAG written"
echo " - Rollback  : sh $HICAR_BAK_DIR/uninstall_hicar_icon.sh (keeps ICCOA intact!)"
echo "================================================================"

if [ "$NO_REBOOT" = "0" ]; then
    echo "Rebooting head unit in 3 seconds (pass --no-reboot to skip)..."
    sleep 3
    echo gem-reset > /dev/ooc/system
fi
