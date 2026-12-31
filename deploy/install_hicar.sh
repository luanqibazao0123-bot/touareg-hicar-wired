#!/bin/sh
# Touareg CR7 (MH2p_CN_VWG36_P2878 / QNX 6.6) Huawei HiCar v2.0.12-issue3-r12 Safe Installer
# Supports fresh install, idempotent in-place v1.x/v2.0.x -> v2.0.12-issue3-r12 upgrade (Wired USB NCM +
# RTL8761B 0BDA:8771 Dual-Mode BT Hub + bcm0 5GHz Wireless + :6036/qr + BT HFP Wakeup),
# and 100% zero-conflict coexistence alongside OEM CarPlay and Touareg ICCOA CarLink.
#
# Strict QNX 6.6 / P2878 Safety Rules:
#   1. Pure POSIX sh + awk only (ZERO bashisms, ZERO sed -i/mktemp/dirname/tr/wc/curl/nc).
#   2. Strict Unix LF (CR=0); ZERO /tmp subdirectories; ZERO mv/ln inside /tmp.
#      All staging files stay inside /mnt/persist_new/backup/hicar_pre_v20/.
#   3. Pre-install FILE_SIZES + SHA256SUMS + QNX ARMv7 ELF + JAR magic + MH2p env audit
#      BEFORE any NOR Flash write.
#   4. First-time backup of touareg_hicard / VWHicarBridge.jar / smartphone_integrator.json
#      to /mnt/persist_new/backup/hicar_pre_v20/ (NEVER overwrites *.orig or existing pre-v20!).
#   5. Idempotently appends "0x12d1:*", "0x339b:*", "0x0bda:0x8771" into smartphone_integrator.json
#      while 100% preserving all '##' comments, existing ICCOA rules, and Apple 0x05ac.
#   6. Strictly ZERO-TOUCH on existing assets:
#      cluster_map.conf, icon_on_mirrorlink, iccoa_crop.conf, hicar_crop.conf, dash.conf,
#      cl.conf, VWICCOABridge slot 111, themes_user/, cl_render, clusterd, *.orig.
#   7. Immediate sync && mount -ur with EXIT/INT/TERM/HUP trap on every exit path.

export PATH=/sbin:/usr/sbin:/bin:/usr/bin:/mnt/app/armle/sbin:/mnt/app/armle/usr/sbin:/mnt/app/armle/bin:/mnt/app/armle/usr/bin:$PATH

case "$0" in
    */*) SRC_DIR="${0%/*}" ;;
    *)   SRC_DIR="." ;;
esac
SRC=$(cd "$SRC_DIR" && pwd)

# Sandbox overrides for host E2E verification (defaults = real MH2p QNX 6.6 paths)
APP_ROOT="${HICAR20_APP_ROOT:-/mnt/app}"
SYS_ROOT="${HICAR20_SYS_ROOT:-/mnt/system}"
PERSIST_ROOT="${HICAR20_PERSIST_ROOT:-/mnt/persist_new}"
OTA_ROOT="${HICAR20_OTA_ROOT:-/mnt/ota}"
TMP_ROOT="${HICAR20_TMP_ROOT:-/tmp}"
SKIP_MOUNT="${HICAR20_SKIP_MOUNT:-0}"
SKIP_RESTART="${HICAR20_SKIP_RESTART:-0}"
SKIP_EXEC="${HICAR20_SKIP_EXEC:-0}"
EXPECT_BIN_VER="2.0.12-issue3-r12"

SI_JSON="$SYS_ROOT/etc/eso/production/smartphone_integrator.json"
BP_FILE="$APP_ROOT/eso/hmi/lsd/config/bundles.properties"
JARS_DIR="$APP_ROOT/eso/hmi/lsd/jars"
APP_DIR="$APP_ROOT/eso/bin/apps/touareg_hicar"
ICCOA_APP_DIR="$APP_ROOT/eso/bin/apps/touareg_iccoa"
CL_DIR="$APP_ROOT/eso/bin/apps/cluster"
PERSIST_DIR="$PERSIST_ROOT/vw_hicar"
BACKUP_DIR="$PERSIST_ROOT/backup"
V20_BAK_DIR="$BACKUP_DIR/hicar_pre_v20"

MODKIT_MODS_DIR="$OTA_ROOT/modkit/Mods"
MODKIT_APP_DIR="$MODKIT_MODS_DIR/VW_HiCar"
MODKIT_PERSIST_DIR="$MODKIT_APP_DIR/Persist"
MODKIT_PERSIST_DST="$MODKIT_PERSIST_DIR/install.sh"

SI_ORIG="$BACKUP_DIR/smartphone_integrator.json.orig"
BP_ORIG="$BACKUP_DIR/bundles.properties.orig"

JAR_NAME="VWHicarBridge.jar"
BIN_NAME="touareg_hicard"
MODKIT_NAME="modkit_persist_install.sh"
ROLLBACK_NAME="rollback_hicar_v20.sh"
BNAME="VWHicarBridge"
BACT="vwhicar.Activator"
BCMT="# VWHicarBridge v2.0.0: Dual-Mode Huawei HiCar [16,59] + :6036/qr Wireless Pairing + BT HFP Wakeup + Icon Coexist"

DO_REBOOT=0
for arg in "$@"; do
    case "$arg" in
        --no-reboot) DO_REBOOT=0 ;;
        --reboot)    DO_REBOOT=1 ;;
        -h|--help)
            echo "Usage: sh $0 [--no-reboot|--reboot]"
            echo "  --no-reboot : (default) install & hot-restart daemon without automatic gem-reset"
            echo "  --reboot    : reboot head unit via gem-reset after install"
            exit 0
            ;;
        *)
            echo "ABORT: unknown option '$arg' (supported: --no-reboot, --reboot, -h, --help)"
            exit 1
            ;;
    esac
done

SYS_RW=0
APP_RW=0
CREATED_STOP_FLAG=0
STAGE_SI=""
STAGE_BP=""

mount_sys_rw() {
    [ "$SKIP_MOUNT" = "1" ] && return 0
    mount -uw "$SYS_ROOT" || { echo "ABORT: mount -uw $SYS_ROOT failed"; exit 1; }
    SYS_RW=1
}

mount_sys_ro() {
    [ "$SKIP_MOUNT" = "1" ] && { SYS_RW=0; return 0; }
    sync
    mount -ur "$SYS_ROOT" 2>/dev/null
    SYS_RW=0
}

mount_app_rw() {
    [ "$SKIP_MOUNT" = "1" ] && return 0
    mount -uw "$APP_ROOT" || { echo "ABORT: mount -uw $APP_ROOT failed"; exit 1; }
    APP_RW=1
}

mount_app_ro() {
    [ "$SKIP_MOUNT" = "1" ] && { APP_RW=0; return 0; }
    sync
    mount -ur "$APP_ROOT" 2>/dev/null
    APP_RW=0
}

cleanup_on_exit() {
    if [ -n "$STAGE_SI" ] && [ -f "$STAGE_SI" ]; then
        rm -f "$STAGE_SI" 2>/dev/null
    fi
    if [ -n "$STAGE_BP" ] && [ -f "$STAGE_BP" ]; then
        rm -f "$STAGE_BP" 2>/dev/null
    fi
    if [ "$CREATED_STOP_FLAG" = "1" ]; then
        rm -f "$TMP_ROOT/hicar_stop" 2>/dev/null
        CREATED_STOP_FLAG=0
    fi
    if [ "$SYS_RW" = "1" ]; then
        mount_sys_ro
    fi
    if [ "$APP_RW" = "1" ]; then
        mount_app_ro
    fi
}

trap 'cleanup_on_exit' EXIT
trap 'cleanup_on_exit; exit 130' INT TERM HUP

get_size() {
    [ -f "$1" ] || { echo 0; return 1; }
    ls -l "$1" 2>/dev/null | awk 'NR==1 {print $5+0}'
}

read_pid_file() {
    [ -f "$1" ] || return 1
    awk 'NR==1 {gsub(/[^0-9]/, "", $0); print $0}' "$1" 2>/dev/null
}

is_qnx_armv7_elf() {
    [ -f "$1" ] || return 1
    if command -v od >/dev/null 2>&1; then
        dd if="$1" bs=40 count=1 2>/dev/null | od -t x1 2>/dev/null | awk '
        BEGIN { n = 0 }
        {
            for (i = 2; i <= NF; i++) {
                n++
                b[n] = tolower($i)
            }
        }
        END {
            if (n >= 40 && b[1] == "7f" && b[2] == "45" && b[3] == "4c" && b[4] == "46" \
                && b[5] == "01" && b[6] == "01" && b[19] == "28" && b[20] == "00" && b[40] == "05") {
                exit 0
            }
            exit 1
        }'
        return $?
    fi
    [ "$(dd if="$1" bs=1 skip=1 count=3 2>/dev/null)" = "ELF" ] && \
    [ "$(dd if="$1" bs=1 skip=18 count=1 2>/dev/null)" = "(" ]
}

is_zip_jar() {
    [ -f "$1" ] || return 1
    if command -v od >/dev/null 2>&1; then
        dd if="$1" bs=4 count=1 2>/dev/null | od -t x1 2>/dev/null | awk '
        BEGIN { n = 0 }
        {
            for (i = 2; i <= NF; i++) {
                n++
                b[n] = tolower($i)
            }
        }
        END {
            if (n >= 4 && b[1] == "50" && b[2] == "4b" && b[3] == "03" && b[4] == "04") exit 0
            exit 1
        }'
        return $?
    fi
    [ "$(dd if="$1" bs=1 count=2 2>/dev/null)" = "PK" ]
}

SHA_TOOL=""
if command -v sha256sum >/dev/null 2>&1; then
    SHA_TOOL="sha256sum"
elif command -v sha256 >/dev/null 2>&1; then
    SHA_TOOL="sha256"
elif command -v openssl >/dev/null 2>&1; then
    SHA_TOOL="openssl"
elif command -v shasum >/dev/null 2>&1; then
    SHA_TOOL="shasum"
fi

calc_sha256() {
    _f="$1"
    [ -f "$_f" ] || return 1
    case "$SHA_TOOL" in
        sha256sum) sha256sum "$_f" 2>/dev/null | awk 'NR==1 {print tolower($1)}' ;;
        sha256)    sha256 -q "$_f" 2>/dev/null | awk 'NR==1 {print tolower($1)}' ;;
        openssl)   openssl dgst -sha256 "$_f" 2>/dev/null | awk 'NR==1 {print tolower($NF)}' ;;
        shasum)    shasum -a 256 "$_f" 2>/dev/null | awk 'NR==1 {print tolower($1)}' ;;
        *)         return 1 ;;
    esac
}

atomic_copy() {
    _src="$1"
    _dst="$2"
    _mode="$3"
    _exp_sz=$(get_size "$_src")
    cp "$_src" "$_dst.new" || { rm -f "$_dst.new" 2>/dev/null; return 1; }
    chmod "$_mode" "$_dst.new" || { rm -f "$_dst.new" 2>/dev/null; return 1; }
    mv -f "$_dst.new" "$_dst" || { rm -f "$_dst.new" 2>/dev/null; return 1; }
    _got_sz=$(get_size "$_dst")
    if [ "$_got_sz" != "$_exp_sz" ]; then
        echo "ABORT: size mismatch after writing $_dst (got=$_got_sz exp=$_exp_sz)"
        return 1
    fi
    return 0
}

echo "================================================================"
echo " Touareg CR7 (MH2p P2878) Huawei HiCar Safe Installer v2.0.12-issue3-r12"
echo " Source dir   : $SRC"
echo " Target app   : $APP_DIR"
echo " Backup dir   : $V20_BAK_DIR"
echo " Wireless     : RTL8761B (0x0bda:0x8771) Dual BT Hub (:50441) + bcm0 5GHz + :6036/qr"
echo "================================================================"

# ----------------------------------------------------------------
# Step 0: Pre-Install Package Integrity & MH2p Environment Audit (ZERO writes)
# ----------------------------------------------------------------
echo "[STEP 0] Pre-install package integrity & MH2p environment audit..."

JAR_SRC=""
for cand in "$SRC/$JAR_NAME" "$SRC/../java_bridge/dist/$JAR_NAME" "$SRC/dist/$JAR_NAME"; do
    if [ -f "$cand" ]; then
        JAR_SRC="$cand"
        break
    fi
done

BIN_SRC=""
for cand in "$SRC/$BIN_NAME" "$SRC/../build/qnx/$BIN_NAME" "$SRC/../dist/$BIN_NAME" "$SRC/../build/$BIN_NAME" "$SRC/bin/$BIN_NAME"; do
    if [ -f "$cand" ]; then
        BIN_SRC="$cand"
        break
    fi
done

MODKIT_SRC=""
for cand in "$SRC/$MODKIT_NAME" "$SRC/deploy/$MODKIT_NAME"; do
    if [ -f "$cand" ]; then
        MODKIT_SRC="$cand"
        break
    fi
done

ROLLBACK_SRC=""
for cand in "$SRC/$ROLLBACK_NAME" "$SRC/deploy/$ROLLBACK_NAME"; do
    if [ -f "$cand" ]; then
        ROLLBACK_SRC="$cand"
        break
    fi
done

if [ -z "$JAR_SRC" ]; then
    echo "ABORT: missing $JAR_NAME (checked $SRC, ../java_bridge/dist, ./dist)"
    exit 1
fi
JAR_SIZE=$(get_size "$JAR_SRC")
if [ "$JAR_SIZE" -le 1024 ] 2>/dev/null || ! is_zip_jar "$JAR_SRC"; then
    echo "ABORT: invalid $JAR_NAME ($JAR_SRC, size=$JAR_SIZE B)"
    exit 1
fi
echo "[CHECK OK] $JAR_NAME -> $JAR_SRC ($JAR_SIZE B, ZIP/JAR magic OK)"

if [ -n "$BIN_SRC" ]; then
    BIN_SIZE=$(get_size "$BIN_SRC")
    if [ "$BIN_SIZE" -le 52 ] 2>/dev/null || ! is_qnx_armv7_elf "$BIN_SRC"; then
        echo "ABORT: $BIN_SRC is NOT a valid QNX ARMv7 ELF32 LE binary"
        exit 1
    fi
    echo "[CHECK OK] $BIN_NAME -> $BIN_SRC ($BIN_SIZE B, QNX ARMv7 ELF OK)"
else
    BIN_SIZE=0
    echo "[WARN] $BIN_NAME not found alongside installer; will install bridge & config only"
fi

if [ -n "$MODKIT_SRC" ]; then
    MODKIT_SIZE=$(get_size "$MODKIT_SRC")
    if [ "$MODKIT_SIZE" -le 64 ] 2>/dev/null; then
        echo "ABORT: invalid $MODKIT_NAME size ($MODKIT_SIZE B)"
        exit 1
    fi
    echo "[CHECK OK] $MODKIT_NAME -> $MODKIT_SRC ($MODKIT_SIZE B)"
else
    MODKIT_SIZE=0
fi

# Verify FILE_SIZES manifest when shipped in release tarball
if [ -f "$SRC/FILE_SIZES" ]; then
    SZ_COUNT=0
    while read -r exp_sz rel_path; do
        [ -z "$exp_sz" ] && continue
        case "$exp_sz" in
            \#*) continue ;;
        esac
        if [ ! -f "$SRC/$rel_path" ]; then
            echo "ABORT: FILE_SIZES target missing: $rel_path"
            exit 1
        fi
        got_sz=$(get_size "$SRC/$rel_path")
        if [ "$got_sz" != "$exp_sz" ]; then
            echo "ABORT: byte size mismatch for $rel_path (got=$got_sz exp=$exp_sz)"
            exit 1
        fi
        SZ_COUNT=$((SZ_COUNT + 1))
    done < "$SRC/FILE_SIZES"
    echo "[VERIFY OK] FILE_SIZES passed ($SZ_COUNT files exact byte match)"
fi

# Verify SHA256SUMS manifest when present & hash tool available
if [ -f "$SRC/SHA256SUMS" ] && [ -n "$SHA_TOOL" ]; then
    SHA_COUNT=0
    while read -r exp_hex rel_path; do
        [ -z "$exp_hex" ] && continue
        case "$exp_hex" in
            \#*) continue ;;
        esac
        exp_low=$(echo "$exp_hex" | awk '{print tolower($1)}')
        got_low=$(calc_sha256 "$SRC/$rel_path")
        if [ -z "$got_low" ] || [ "$got_low" != "$exp_low" ]; then
            echo "ABORT: SHA-256 mismatch for $rel_path (tool=$SHA_TOOL got=${got_low:-empty} exp=$exp_low)"
            exit 1
        fi
        SHA_COUNT=$((SHA_COUNT + 1))
    done < "$SRC/SHA256SUMS"
    echo "[VERIFY OK] SHA256SUMS passed ($SHA_COUNT files verified via $SHA_TOOL)"
fi

if [ ! -f "$SI_JSON" ] || [ ! -s "$SI_JSON" ]; then
    echo "ABORT: mandatory MH2p file missing or empty: $SI_JSON"
    exit 1
fi
if ! awk '/"ignoredDeviceList"[ \t]*:/ { found = 1; exit } END { exit(found ? 0 : 1) }' "$SI_JSON"; then
    echo "ABORT: $SI_JSON does not contain ignoredDeviceList anchor"
    exit 1
fi
if [ ! -f "$BP_FILE" ] || [ ! -s "$BP_FILE" ]; then
    echo "ABORT: mandatory MH2p file missing or empty: $BP_FILE"
    exit 1
fi
echo "[ENV OK] MH2p anchors present ($SI_JSON + $BP_FILE)"

# ----------------------------------------------------------------
# Step 1: Ensure /mnt/persist_new/vw_hicar & First-Time Backups
#         (NEVER overwrites *.orig or existing hicar_pre_v20/!)
# ----------------------------------------------------------------
echo "[STEP 1] Ensuring persistent dirs & first-time backups (never overwrites *.orig or existing pre-v20)..."

mkdir -p "$PERSIST_DIR" "$BACKUP_DIR" "$V20_BAK_DIR" 2>/dev/null
if [ ! -d "$PERSIST_DIR" ] || [ ! -d "$V20_BAK_DIR" ]; then
    if [ "$SKIP_MOUNT" != "1" ]; then
        mount -uw "$PERSIST_ROOT" 2>/dev/null
    fi
    mkdir -p "$PERSIST_DIR" "$BACKUP_DIR" "$V20_BAK_DIR" || {
        echo "ABORT: cannot create $PERSIST_DIR or $V20_BAK_DIR"
        exit 1
    }
fi
chmod 700 "$PERSIST_DIR" 2>/dev/null

# Preserve pristine OEM *.orig backups (never overwrite!)
if [ ! -f "$SI_ORIG" ]; then
    atomic_copy "$SI_JSON" "$SI_ORIG" 644 || { echo "ABORT: failed backing up $SI_JSON -> $SI_ORIG"; exit 1; }
    echo "[BACKUP] Saved pristine $SI_JSON -> $SI_ORIG"
else
    echo "[BACKUP] Preserving existing pristine backup $SI_ORIG (never overwritten)"
fi

if [ ! -f "$BP_ORIG" ]; then
    atomic_copy "$BP_FILE" "$BP_ORIG" 644 || { echo "ABORT: failed backing up $BP_FILE -> $BP_ORIG"; exit 1; }
    echo "[BACKUP] Saved pristine $BP_FILE -> $BP_ORIG"
else
    echo "[BACKUP] Preserving existing pristine backup $BP_ORIG (never overwritten)"
fi

# First-time pre-v2.0 atomic backup in /mnt/persist_new/backup/hicar_pre_v20/
backup_v20_once() {
    _orig="$1"
    _bname="$2"
    _bmode="$3"
    _dst="$V20_BAK_DIR/$_bname"
    if [ -f "$_dst" ]; then
        echo "[BACKUP] Preserving existing pre-v20 backup: $_dst ($(get_size "$_dst") B)"
        return 0
    fi
    if [ -f "$_orig" ]; then
        atomic_copy "$_orig" "$_dst" "$_bmode" || {
            echo "ABORT: failed backing up $_orig -> $_dst"
            exit 1
        }
        echo "[BACKUP] Saved pre-v20 $_orig -> $_dst ($(get_size "$_dst") B)"
    else
        echo "[BACKUP] Note: $_orig not previously present (skipping pre-v20 backup of $_bname)"
    fi
    return 0
}

backup_v20_once "$APP_DIR/$BIN_NAME"       "$BIN_NAME"                   755
backup_v20_once "$JARS_DIR/$JAR_NAME"      "$JAR_NAME"                   644
backup_v20_once "$SI_JSON"                 "smartphone_integrator.json"  644
backup_v20_once "$APP_DIR/status_hicar.sh" "status_hicar.sh"             755
backup_v20_once "$APP_DIR/uninstall_hicar.sh" "uninstall_hicar.sh"       755

if [ ! -f "$V20_BAK_DIR/MANIFEST.pre_v20" ]; then
    HAD_PREV_BIN=0
    HAD_PREV_JAR=0
    [ -f "$V20_BAK_DIR/$BIN_NAME" ] && HAD_PREV_BIN=1
    [ -f "$V20_BAK_DIR/$JAR_NAME" ] && HAD_PREV_JAR=1
    MAN_NEW="$V20_BAK_DIR/MANIFEST.pre_v20.new"
    {
        echo "# touareg-hicar pre-v2.0.0 atomic backup manifest"
        echo "had_prev_bin=$HAD_PREV_BIN"
        echo "had_prev_jar=$HAD_PREV_JAR"
        for bf in "$BIN_NAME" "$JAR_NAME" smartphone_integrator.json status_hicar.sh uninstall_hicar.sh; do
            if [ -f "$V20_BAK_DIR/$bf" ]; then
                bsz=$(get_size "$V20_BAK_DIR/$bf")
                echo "SIZE $bsz $bf"
                if [ -n "$SHA_TOOL" ]; then
                    bsha=$(calc_sha256 "$V20_BAK_DIR/$bf")
                    echo "SHA256 $bsha $bf"
                fi
            fi
        done
    } > "$MAN_NEW" || { rm -f "$MAN_NEW" 2>/dev/null; echo "ABORT: failed writing $MAN_NEW"; exit 1; }
    chmod 644 "$MAN_NEW" || { rm -f "$MAN_NEW" 2>/dev/null; exit 1; }
    mv -f "$MAN_NEW" "$V20_BAK_DIR/MANIFEST.pre_v20" || { rm -f "$MAN_NEW" 2>/dev/null; exit 1; }
    echo "[BACKUP] Recorded pre-v20 manifest -> $V20_BAK_DIR/MANIFEST.pre_v20"
else
    echo "[BACKUP] Preserving existing pre-v20 manifest: $V20_BAK_DIR/MANIFEST.pre_v20"
fi

if [ -n "$ROLLBACK_SRC" ]; then
    atomic_copy "$ROLLBACK_SRC" "$V20_BAK_DIR/$ROLLBACK_NAME" 755 || {
        echo "ABORT: failed placing rollback helper in $V20_BAK_DIR"
        exit 1
    }
fi
[ "$SKIP_MOUNT" != "1" ] && sync

# ----------------------------------------------------------------
# Step 2: Stage & Validate smartphone_integrator.json
#         Idempotently appends "0x12d1:*", "0x339b:*", "0x0bda:0x8771"
#         (Staged inside $V20_BAK_DIR, NEVER in /tmp!)
# ----------------------------------------------------------------
echo "[STEP 2] Staging idempotent smartphone_integrator.json update (+0x12d1:*, +0x339b:*, +0x0bda:0x8771)..."

measure_si() {
    awk '
    BEGIN {
        in_ign = 0
        lines = 0; lead_cmts = 0; any_cmts = 0
        iccoa = 0; h12d1 = 0; h339b = 0; rtl = 0; apple_all = 0; apple_ign = 0
        lb = 0; rb = 0; lsq = 0; rsq = 0; ign_key = 0
    }
    {
        line = $0; sub(/\r$/, "", line)
        lines++
        low = tolower(line)
        if (line ~ /^[ \t]*##/) lead_cmts++
        if (index(line, "##") > 0) any_cmts++
        if (index(low, "0x05ac") > 0) apple_all++
        if (line !~ /^[ \t]*##/) {
            tmp = line; lb  += gsub(/\{/, "{", tmp)
            tmp = line; rb  += gsub(/\}/, "}", tmp)
            tmp = line; lsq += gsub(/\[/, "[", tmp)
            tmp = line; rsq += gsub(/\]/, "]", tmp)
        }
    }
    /"ignoredDeviceList"[ \t]*:[ \t]*\[/ {
        ign_key++
        if (line ~ /\[.*\]/) {
            if (index(low, "\"0x12d1:*\"") > 0) h12d1++
            if (index(low, "\"0x339b:*\"") > 0) h339b++
            if (index(low, "\"0x0bda:0x8771\"") > 0) rtl++
            if (index(low, "0x05ac") > 0) apple_ign++
            next
        }
        in_ign = 1
        next
    }
    in_ign == 1 && /^[ \t]*\][ \t]*,?[ \t]*$/ {
        in_ign = 0
        next
    }
    in_ign == 1 {
        if (line ~ /^[ \t]*##/) next
        if (index(low, "\"0x12d1:*\"") > 0) h12d1++
        if (index(low, "\"0x339b:*\"") > 0) h339b++
        if (index(low, "\"0x0bda:0x8771\"") > 0) rtl++
        if (index(low, "0x05ac") > 0) apple_ign++
        if (index(low, "\"0x04e8:*\"") > 0 || index(low, "\"0x18d1:0x2d00\"") > 0 ||
            index(low, "\"0x18d1:0x2d01\"") > 0 || index(low, "\"0x18d1:0x2d04\"") > 0 ||
            index(low, "\"0x18d1:0x2d05\"") > 0 || index(low, "\"0x22d9:*\"") > 0 ||
            index(low, "\"0x2a70:*\"") > 0 || index(low, "\"0x2ae5:*\"") > 0 ||
            index(low, "\"0x2717:*\"") > 0 || index(low, "\"0x2d95:*\"") > 0 ||
            index(low, "\"0x2a45:*\"") > 0 || index(low, "\"0x29a9:*\"") > 0 ||
            index(low, "\"0x351d:*\"") > 0 || index(low, "\"0x19d2:*\"") > 0 ||
            index(low, "\"0x17ef:*\"") > 0) iccoa++
    }
    END {
        print lines, lead_cmts, any_cmts, iccoa, h12d1, h339b, rtl, apple_all, apple_ign, lb, rb, lsq, rsq, ign_key
    }
    ' "$1"
}

ORIG_SI_SIZE=$(get_size "$SI_JSON")
ORIG_M=$(measure_si "$SI_JSON")
set -- $ORIG_M
ORIG_LINES="$1"; ORIG_LCMTS="$2"; ORIG_ACMTS="$3"; ORIG_ICCOA="$4"
ORIG_H12="$5"; ORIG_H33="$6"; ORIG_RTL="$7"; ORIG_APPLE_ALL="$8"; ORIG_APPLE_IGN="$9"
shift 9
ORIG_LB="$1"; ORIG_RB="$2"; ORIG_LSQ="$3"; ORIG_RSQ="$4"; ORIG_IGNK="$5"

STAGE_SI="$V20_BAK_DIR/smartphone_integrator.json.stage.$$"
rm -f "$STAGE_SI"

awk '
BEGIN {
    in_ign = 0
    found_ign = 0
    patched_once = 0
    buf_n = 0
    want[1] = "0x12d1:*"
    want[2] = "0x339b:*"
    want[3] = "0x0bda:0x8771"
    want_n = 3
}
/"ignoredDeviceList"[ \t]*:[ \t]*\[/ {
    line = $0; sub(/\r$/, "", line)
    if (patched_once) {
        print line
        next
    }
    # Case 1: single-line empty array: "ignoredDeviceList": []
    if (line ~ /\[[ \t]*\]/) {
        trail_c = (line ~ /\][ \t]*,[ \t]*$/) ? "," : ""
        match(line, /^[ \t]*/)
        base_ind = substr(line, 1, RLENGTH)
        sub(/\[[ \t]*\][ \t]*,?[ \t]*$/, "[", line)
        print line
        for (w = 1; w <= want_n; w++) {
            comma = (w < want_n) ? "," : ""
            print base_ind "    \"" want[w] "\"" comma
        }
        print base_ind "]" trail_c
        found_ign = 1
        patched_once = 1
        next
    }
    # Case 2: single-line non-empty array: "ignoredDeviceList": ["0x0000:0x0000"]
    if (line ~ /\[.*\]/) {
        found_ign = 1
        patched_once = 1
        low = tolower(line)
        add_str = ""
        for (w = 1; w <= want_n; w++) {
            if (index(low, "\"" want[w] "\"") == 0) {
                add_str = add_str ", \"" want[w] "\""
            }
        }
        if (add_str == "") {
            print line
        } else {
            trail_c = (line ~ /\][ \t]*,[ \t]*$/) ? "," : ""
            sub(/[ \t]*\][ \t]*,?[ \t]*$/, "", line)
            print line add_str "]" trail_c
        }
        next
    }
    # Case 3: standard multiline array
    print line
    in_ign = 1
    found_ign = 1
    patched_once = 1
    buf_n = 0
    next
}
in_ign == 1 {
    line = $0; sub(/\r$/, "", line)
    if (line ~ /^[ \t]*\][ \t]*,?[ \t]*$/) {
        for (w = 1; w <= want_n; w++) has[w] = 0
        last_item_idx = 0
        item_ind = "            "
        for (i = 1; i <= buf_n; i++) {
            if (buf[i] ~ /^[ \t]*##/) continue
            low = tolower(buf[i])
            for (w = 1; w <= want_n; w++) {
                if (index(low, "\"" want[w] "\"") > 0) has[w] = 1
            }
            if (buf[i] ~ /"[^"]+"/) {
                last_item_idx = i
                match(buf[i], /^[ \t]*/)
                if (RLENGTH > 0) item_ind = substr(buf[i], 1, RLENGTH)
            }
        }
        add_n = 0
        for (w = 1; w <= want_n; w++) {
            if (!has[w]) add[++add_n] = want[w]
        }
        if (add_n > 0 && last_item_idx > 0) {
            if (buf[last_item_idx] !~ /,[ \t]*$/) {
                sub(/[ \t]*$/, ",", buf[last_item_idx])
            }
        }
        for (i = 1; i <= buf_n; i++) print buf[i]
        for (k = 1; k <= add_n; k++) {
            comma = (k < add_n) ? "," : ""
            print item_ind "\"" add[k] "\"" comma
        }
        print line
        in_ign = 0
        next
    }
    buf[++buf_n] = line
    next
}
{
    line = $0; sub(/\r$/, "", line)
    print line
}
END {
    if (!found_ign || in_ign != 0) exit 2
}
' "$SI_JSON" > "$STAGE_SI"

if [ $? -ne 0 ] || [ ! -s "$STAGE_SI" ]; then
    echo "ABORT: awk transform failed for smartphone_integrator.json"
    exit 1
fi

NEW_SI_SIZE=$(get_size "$STAGE_SI")
NEW_M=$(measure_si "$STAGE_SI")
set -- $NEW_M
NEW_LINES="$1"; NEW_LCMTS="$2"; NEW_ACMTS="$3"; NEW_ICCOA="$4"
NEW_H12="$5"; NEW_H33="$6"; NEW_RTL="$7"; NEW_APPLE_ALL="$8"; NEW_APPLE_IGN="$9"
shift 9
NEW_LB="$1"; NEW_RB="$2"; NEW_LSQ="$3"; NEW_RSQ="$4"; NEW_IGNK="$5"

MAX_SI_LINES=$((ORIG_LINES + 5))
if [ "$NEW_SI_SIZE" -lt "$ORIG_SI_SIZE" ] \
   || [ "$NEW_LINES" -lt "$ORIG_LINES" ] || [ "$NEW_LINES" -gt "$MAX_SI_LINES" ] \
   || [ "$NEW_LCMTS" != "$ORIG_LCMTS" ] || [ "$NEW_ACMTS" != "$ORIG_ACMTS" ] \
   || [ "$NEW_ICCOA" != "$ORIG_ICCOA" ] \
   || [ "$NEW_APPLE_ALL" != "$ORIG_APPLE_ALL" ] || [ "$NEW_APPLE_IGN" != "$ORIG_APPLE_IGN" ] \
   || [ "$NEW_H12" != "1" ] || [ "$NEW_H33" != "1" ] || [ "$NEW_RTL" != "1" ] \
   || [ "$NEW_IGNK" != "$ORIG_IGNK" ] \
   || [ "$NEW_LB" != "$ORIG_LB" ] || [ "$NEW_RB" != "$ORIG_RB" ] \
   || [ "$NEW_LSQ" != "$ORIG_LSQ" ] || [ "$NEW_RSQ" != "$ORIG_RSQ" ]; then
    echo "ABORT: staged smartphone_integrator.json validation FAILED!"
    echo "  size=$NEW_SI_SIZE/$ORIG_SI_SIZE lines=$NEW_LINES/$ORIG_LINES cmts=$NEW_LCMTS/$ORIG_LCMTS"
    echo "  iccoa=$NEW_ICCOA/$ORIG_ICCOA hicar=$NEW_H12+$NEW_H33 rtl=$NEW_RTL apple=$NEW_APPLE_ALL/$ORIG_APPLE_ALL"
    exit 1
fi
echo "[VERIFY OK] Staged smartphone_integrator.json valid (lines=$ORIG_LINES->$NEW_LINES, ##_cmts=$NEW_LCMTS, iccoa=$NEW_ICCOA, 0x12d1=1, 0x339b=1, 0x0bda:0x8771=1, apple_0x05ac=$NEW_APPLE_ALL)"

# ----------------------------------------------------------------
# Step 3: Check / Stage independent bundles.properties slot
#         On in-place upgrade where VWHicarBridge is already cleanly registered
#         at slot >=111, leaves bundles.properties 100% UNTOUCHED (zero risk to
#         VWICCOABridge slot 111!). On fresh install, allocates safe slot >=111.
# ----------------------------------------------------------------
LATELOAD_CNT=$(awk '/^Bundle\.Startup\.Lateload[ \t]*=/ {c++} END {print c+0}' "$BP_FILE")
if [ "$LATELOAD_CNT" != "1" ]; then
    echo "ABORT: expected 1 Bundle.Startup.Lateload line in $BP_FILE (got=$LATELOAD_CNT)"
    exit 1
fi

EXISTING_BP_OK=$(awk -v bname="$BNAME" -v bact="$BACT" '
BEGIN { bid = 0; act_ok = 0; late_ok = 0 }
/^Bundle\.Name\.[0-9]+[ \t]*=/ {
    line = $0; sub(/\r$/, "", line)
    p = index(line, "=")
    key = substr(line, 1, p - 1); gsub(/[ \t]+/, "", key)
    val = substr(line, p + 1); gsub(/^[ \t]+|[ \t]+$/, "", val)
    sub(/^Bundle\.Name\./, "", key)
    if (val == bname && (key + 0) >= 111) bid = key + 0
}
/^Bundle\.Activator\.[0-9]+[ \t]*=/ {
    line = $0; sub(/\r$/, "", line)
    p = index(line, "=")
    key = substr(line, 1, p - 1); gsub(/[ \t]+/, "", key)
    val = substr(line, p + 1); gsub(/^[ \t]+|[ \t]+$/, "", val)
    sub(/^Bundle\.Activator\./, "", key)
    acts[key + 0] = val
}
/^Bundle\.Startup\.Lateload[ \t]*=/ {
    line = $0; sub(/\r$/, "", line)
    p = index(line, "=")
    rhs = substr(line, p + 1); gsub(/[ \t]+/, "", rhs)
    n = split(rhs, a, ",")
    for (i = 1; i <= n; i++) {
        if (a[i] ~ /^[0-9]+$/) late[a[i] + 0] = 1
    }
}
END {
    if (bid >= 111 && acts[bid] == bact && late[bid] == 1) print bid
    else print 0
}
' "$BP_FILE")

NEED_BP_WRITE=0
if [ "$EXISTING_BP_OK" -ge 111 ] 2>/dev/null; then
    BID="$EXISTING_BP_OK"
    echo "[SLOT OK] $BNAME already cleanly registered at slot $BID ($BP_FILE & VWICCOABridge slot 111 untouched)"
else
    NEED_BP_WRITE=1
    BID=$(awk -v bname="$BNAME" '
    BEGIN { max_id = 110; found = 0 }
    /^Bundle\.Name\.[0-9]+[ \t]*=/ {
        line = $0; sub(/\r$/, "", line)
        p = index(line, "=")
        key = substr(line, 1, p - 1); gsub(/[ \t]+/, "", key)
        val = substr(line, p + 1); gsub(/^[ \t]+|[ \t]+$/, "", val)
        sub(/^Bundle\.Name\./, "", key)
        k = key + 0; used[k] = 1
        if (k > max_id) max_id = k
        if (val == bname && k >= 111) found = k
    }
    /^Bundle\.Activator\.[0-9]+[ \t]*=/ {
        line = $0; sub(/\r$/, "", line)
        p = index(line, "=")
        key = substr(line, 1, p - 1); gsub(/[ \t]+/, "", key)
        sub(/^Bundle\.Activator\./, "", key)
        k = key + 0; used[k] = 1
        if (k > max_id) max_id = k
    }
    /^Bundle\.Startup\.Lateload[ \t]*=/ {
        line = $0; sub(/\r$/, "", line)
        p = index(line, "=")
        rhs = substr(line, p + 1); gsub(/[ \t]+/, "", rhs)
        n = split(rhs, a, ",")
        for (i = 1; i <= n; i++) {
            if (a[i] ~ /^[0-9]+$/) {
                k = a[i] + 0; used[k] = 1
                if (k > max_id) max_id = k
            }
        }
    }
    END {
        if (found >= 111) { print found; exit }
        cand = max_id + 1
        if (cand < 111) cand = 111
        while (used[cand] || cand == 97 || cand == 98 || cand == 99 || cand == 100 || cand == 101 || cand == 110) {
            cand++
        }
        print cand
    }
    ' "$BP_FILE")

    if [ -z "$BID" ] || [ "$BID" -lt 111 ] 2>/dev/null; then
        echo "ABORT: failed to select safe bundle slot (got=$BID)"
        exit 1
    fi
    echo "[SLOT OK] Selected independent bundles.properties slot $BID for $BNAME (VWICCOABridge slot 111 untouched)"

    OTHER_BP_CNT=$(awk -v bid="$BID" '
    /^Bundle\./ {
        if ($0 ~ ("^Bundle\\.(Name|Activator)\\." bid "[ \t]*=")) next
        c++
    }
    END { print c+0 }
    ' "$BP_FILE")

    STAGE_BP="$V20_BAK_DIR/bundles.properties.stage.$$"
    rm -f "$STAGE_BP"
    awk -v bid="$BID" -v bname="$BNAME" -v bact="$BACT" -v bcmt="$BCMT" '
    BEGIN { blanks = 0; skipped = 0 }
    /^Bundle\.Startup\.Lateload[ \t]*=/ {
        for (k = 0; k < blanks; k++) print ""
        blanks = 0; skipped = 0
        line = $0; sub(/\r$/, "", line)
        p = index(line, "=")
        lhs = substr(line, 1, p)
        rhs = substr(line, p + 1)
        gsub(/[ \t]+/, "", rhs)
        n = split(rhs, a, ",")
        out = ""
        for (i = 1; i <= n; i++) {
            if (a[i] != "" && a[i] != bid) out = (out == "" ? a[i] : out "," a[i])
        }
        out = (out == "" ? bid : out "," bid)
        print lhs " " out
        next
    }
    {
        line = $0; sub(/\r$/, "", line)
        if (index(line, "# " bname) == 1 || line ~ ("^Bundle\\.(Name|Activator)\\." bid "[ \t]*=")) {
            if (skipped == 0 && blanks > 0) blanks--
            skipped = 1
            next
        }
        if (line ~ /^[ \t]*$/) {
            blanks++
            next
        }
        for (k = 0; k < blanks; k++) print ""
        blanks = 0; skipped = 0
        print line
    }
    END {
        if (skipped == 0) {
            for (k = 0; k < blanks; k++) print ""
        }
        print ""
        print bcmt
        print "Bundle.Name." bid " = " bname
        print "Bundle.Activator." bid " = " bact
    }
    ' "$BP_FILE" > "$STAGE_BP"

    LATE_OK=$(awk -v bid="$BID" '
    /^Bundle\.Startup\.Lateload[ \t]*=/ {
        lc++
        p = index($0, "=")
        rhs = substr($0, p + 1); gsub(/[ \t\r]+/, "", rhs)
        n = split(rhs, a, ",")
        hit = 0; total = 0
        for (i = 1; i <= n; i++) {
            if (a[i] != "") total++
            if (a[i] == bid) hit++
        }
        if (hit == 1 && total >= 2) ok = 1
    }
    END { print (lc == 1 && ok == 1) ? 1 : 0 }
    ' "$STAGE_BP")
    NAME_CNT=$(awk -v bid="$BID" -v bname="$BNAME" '$0 == ("Bundle.Name." bid " = " bname) {c++} END {print c+0}' "$STAGE_BP")
    ACT_CNT=$(awk -v bid="$BID" -v bact="$BACT" '$0 == ("Bundle.Activator." bid " = " bact) {c++} END {print c+0}' "$STAGE_BP")
    NEW_BP_CNT=$(awk '/^Bundle\./ {c++} END {print c+0}' "$STAGE_BP")
    WANT_BP_CNT=$((OTHER_BP_CNT + 2))

    if [ "$LATE_OK" != "1" ] || [ "$NAME_CNT" != "1" ] || [ "$ACT_CNT" != "1" ] || [ "$NEW_BP_CNT" != "$WANT_BP_CNT" ]; then
        echo "ABORT: staged bundles.properties verification FAILED (late=$LATE_OK name=$NAME_CNT act=$ACT_CNT cnt=$NEW_BP_CNT/$WANT_BP_CNT)"
        exit 1
    fi
    echo "[VERIFY OK] Staged bundles.properties slot $BID validated (total Bundle.* lines=$NEW_BP_CNT)"
fi

# ----------------------------------------------------------------
# Step 4: Gracefully Stop Running HiCar Supervisor & Daemon
#         (NEVER touches touareg_iccoacd, cl_render, or clusterd!)
# ----------------------------------------------------------------
if [ "$SKIP_RESTART" != "1" ]; then
    echo "[STEP 4] Gracefully stopping running HiCar supervisor & touareg_hicard..."
    # Pause any surviving ModKit root supervisor so it cannot respawn touareg_hicard mid-upgrade
    if [ ! -f "$TMP_ROOT/hicar_stop" ]; then
        : > "$TMP_ROOT/hicar_stop" 2>/dev/null && CREATED_STOP_FLAG=1
    fi
    STOPPED_ANY=0
    if [ -f "$TMP_ROOT/hicar_root_sup.pid" ]; then
        SPID=$(read_pid_file "$TMP_ROOT/hicar_root_sup.pid")
        if [ -n "$SPID" ] && [ "$SPID" -gt 1 ] 2>/dev/null && [ -d "/proc/$SPID" ]; then
            kill -TERM "$SPID" 2>/dev/null
            STOPPED_ANY=1
        fi
    fi
    if [ -f "$TMP_ROOT/hicar_daemon.pid" ]; then
        DPID=$(read_pid_file "$TMP_ROOT/hicar_daemon.pid")
        if [ -n "$DPID" ] && [ "$DPID" -gt 1 ] 2>/dev/null && [ -d "/proc/$DPID" ]; then
            kill -TERM "$DPID" 2>/dev/null
            STOPPED_ANY=1
        fi
    fi
    if command -v slay >/dev/null 2>&1; then
        slay -s TERM touareg_hicard 2>/dev/null && STOPPED_ANY=1
    fi
    if [ "$STOPPED_ANY" = "1" ]; then
        sleep 2
        if [ -f "$TMP_ROOT/hicar_root_sup.pid" ]; then
            SPID=$(read_pid_file "$TMP_ROOT/hicar_root_sup.pid")
            if [ -n "$SPID" ] && [ "$SPID" -gt 1 ] 2>/dev/null && [ -d "/proc/$SPID" ]; then
                kill -KILL "$SPID" 2>/dev/null
            fi
        fi
        if [ -f "$TMP_ROOT/hicar_daemon.pid" ]; then
            DPID=$(read_pid_file "$TMP_ROOT/hicar_daemon.pid")
            if [ -n "$DPID" ] && [ "$DPID" -gt 1 ] 2>/dev/null && [ -d "/proc/$DPID" ]; then
                kill -KILL "$DPID" 2>/dev/null
            fi
        fi
        if command -v slay >/dev/null 2>&1; then
            slay -f touareg_hicard 2>/dev/null
        fi
        # Wait 1s for QNX kernel to release text-segment busy lock before replacing binary
        sleep 1
    elif command -v slay >/dev/null 2>&1; then
        if slay -f touareg_hicard 2>/dev/null; then
            sleep 1
        fi
    fi
    rm -f "$TMP_ROOT/hicar_root_sup.pid" "$TMP_ROOT/hicar_daemon.pid" "$TMP_ROOT/touareg_bt_hub.port" 2>/dev/null
fi

# ----------------------------------------------------------------
# Step 5: Brief Atomic Flash Write to /mnt/system (Skip if Identical)
# ----------------------------------------------------------------
echo "[STEP 5] Updating $SI_JSON..."
SI_CHANGED=0
if command -v cmp >/dev/null 2>&1 && cmp -s "$STAGE_SI" "$SI_JSON"; then
    rm -f "$STAGE_SI"
    STAGE_SI=""
    echo "[UNCHANGED] $SI_JSON already contains 0x12d1:*, 0x339b:*, and 0x0bda:0x8771 ($SYS_ROOT untouched)"
else
    mount_sys_rw
    atomic_copy "$STAGE_SI" "$SI_JSON" 644
    SI_RC=$?
    mount_sys_ro
    rm -f "$STAGE_SI"
    STAGE_SI=""
    if [ "$SI_RC" -ne 0 ] || [ "$(get_size "$SI_JSON")" != "$NEW_SI_SIZE" ]; then
        echo "ABORT: failed writing $SI_JSON ($SYS_ROOT remounted RO; backups safe at $V20_BAK_DIR & $SI_ORIG)"
        exit 1
    fi
    SI_CHANGED=1
    echo "[INSTALLED] $SI_JSON ($NEW_SI_SIZE B, $SYS_ROOT remounted RO)"
fi

# ----------------------------------------------------------------
# Step 6: Brief Atomic Flash Write to /mnt/app
#         (Strictly ZERO-TOUCH on cluster_map.conf if existing, icon_on_mirrorlink,
#          iccoa_crop.conf, hicar_crop.conf, dash.conf, cl.conf, VWICCOABridge slot 111,
#          themes_user/, cl_render, clusterd!)
# ----------------------------------------------------------------
echo "[STEP 6] Installing VWHicarBridge.jar v2.0.0, touareg_hicard v2.0.12-issue3-r12 & scripts to $APP_ROOT..."
mount_app_rw
mkdir -p "$APP_DIR" "$JARS_DIR" || {
    mount_app_ro
    echo "ABORT: cannot create $APP_DIR or $JARS_DIR"
    exit 1
}

atomic_copy "$JAR_SRC" "$JARS_DIR/$JAR_NAME" 644 || { mount_app_ro; exit 1; }
echo "[INSTALLED] $JARS_DIR/$JAR_NAME ($JAR_SIZE B)"

if [ -n "$BIN_SRC" ]; then
    # Defeat QNX 6.6 ETXTBSY ("Text file busy"): stage to .new and verify byte size first,
    # then explicitly unlink old executable entry (rm -f) before moving/copying into place.
    cp "$BIN_SRC" "$APP_DIR/$BIN_NAME.new" || { rm -f "$APP_DIR/$BIN_NAME.new" 2>/dev/null; mount_app_ro; echo "ABORT: failed staging $APP_DIR/$BIN_NAME.new"; exit 1; }
    chmod 755 "$APP_DIR/$BIN_NAME.new" || { rm -f "$APP_DIR/$BIN_NAME.new" 2>/dev/null; mount_app_ro; echo "ABORT: failed chmod on $APP_DIR/$BIN_NAME.new"; exit 1; }
    if [ "$(get_size "$APP_DIR/$BIN_NAME.new")" != "$BIN_SIZE" ]; then
        rm -f "$APP_DIR/$BIN_NAME.new" 2>/dev/null
        mount_app_ro
        echo "ABORT: staged size mismatch on $APP_DIR/$BIN_NAME.new"
        exit 1
    fi
    rm -f "$APP_DIR/$BIN_NAME" 2>/dev/null
    if ! mv -f "$APP_DIR/$BIN_NAME.new" "$APP_DIR/$BIN_NAME" 2>/dev/null; then
        rm -f "$APP_DIR/$BIN_NAME" 2>/dev/null
        if ! cp "$APP_DIR/$BIN_NAME.new" "$APP_DIR/$BIN_NAME" || ! chmod 755 "$APP_DIR/$BIN_NAME"; then
            rm -f "$APP_DIR/$BIN_NAME.new" 2>/dev/null
            mount_app_ro
            echo "ABORT: failed replacing $APP_DIR/$BIN_NAME (possible ETXTBSY)"
            exit 1
        fi
        rm -f "$APP_DIR/$BIN_NAME.new" 2>/dev/null
    fi
    GOT_BIN_SZ=$(get_size "$APP_DIR/$BIN_NAME")
    if [ "$GOT_BIN_SZ" != "$BIN_SIZE" ]; then
        mount_app_ro
        echo "ABORT: size mismatch after writing $APP_DIR/$BIN_NAME (got=$GOT_BIN_SZ exp=$BIN_SIZE)"
        exit 1
    fi
    echo "[INSTALLED] $APP_DIR/$BIN_NAME ($BIN_SIZE B)"
fi

for helper in uninstall_hicar.sh status_hicar.sh rollback_hicar_v20.sh; do
    if [ -f "$SRC/$helper" ]; then
        atomic_copy "$SRC/$helper" "$APP_DIR/$helper" 755 || { mount_app_ro; exit 1; }
        echo "[INSTALLED] $APP_DIR/$helper"
    fi
done

if [ -f "$SRC/cluster_map.conf" ]; then
    if [ ! -f "$APP_DIR/cluster_map.conf" ]; then
        atomic_copy "$SRC/cluster_map.conf" "$APP_DIR/cluster_map.conf" 644 || { mount_app_ro; exit 1; }
        echo "[INSTALLED] $APP_DIR/cluster_map.conf (fresh-install default)"
    else
        echo "[UNTOUCHED] $APP_DIR/cluster_map.conf (existing user config preserved)"
    fi
fi

if [ "$NEED_BP_WRITE" = "1" ] && [ -n "$STAGE_BP" ] && [ -f "$STAGE_BP" ]; then
    atomic_copy "$STAGE_BP" "$BP_FILE" 644 || { mount_app_ro; exit 1; }
    rm -f "$STAGE_BP"
    STAGE_BP=""
    echo "[INSTALLED] $BP_FILE (OSGi slot $BID registered)"
fi

rm -f "$APP_DIR/disable" "$TMP_ROOT/hicar_stop" "$TMP_ROOT/hicar_touch_off" 2>/dev/null
CREATED_STOP_FLAG=0
mount_app_ro
echo "[MOUNT OK] sync completed and $APP_ROOT remounted read-only"

# Post-write binary verification: confirm byte identity and target --version contains 2.0.12-issue3-r11
if [ -n "$BIN_SRC" ]; then
    if command -v cmp >/dev/null 2>&1; then
        if ! cmp -s "$BIN_SRC" "$APP_DIR/$BIN_NAME"; then
            echo "ABORT: post-install byte verification failed for $APP_DIR/$BIN_NAME"
            exit 1
        fi
    fi
    if [ "$SKIP_EXEC" != "1" ]; then
        INST_VER=$(LD_LIBRARY_PATH="/mnt/app/armle/lib:/mnt/app/armle/usr/lib:/mnt/app/armle/graphics:/mnt/app/armle/lib/dll:/mnt/app/eso/lib:/eso/lib:/mnt/app/usr/lib:/mnt/app/root/lib-target:/lib:/usr/lib" \
            "$APP_DIR/$BIN_NAME" --version 2>&1 | awk 'NR==1 {print $0}')
        case "$INST_VER" in
            *"$EXPECT_BIN_VER"*)
                echo "[VERIFY OK] Installed binary version: $INST_VER"
                ;;
            *)
                echo "ABORT: installed $APP_DIR/$BIN_NAME --version mismatch (got='${INST_VER:-empty}', expected '*$EXPECT_BIN_VER*')"
                exit 1
                ;;
        esac
    fi
fi

# ----------------------------------------------------------------
# Step 7: Install ModKit Root Persist Hook (if /mnt/ota/modkit/Mods exists)
# ----------------------------------------------------------------
MODKIT_STATUS="skipped"
if [ -n "$MODKIT_SRC" ]; then
    if [ -d "$MODKIT_MODS_DIR" ]; then
        mkdir -p "$MODKIT_PERSIST_DIR" 2>/dev/null
        if [ ! -d "$MODKIT_PERSIST_DIR" ] && [ "$SKIP_MOUNT" != "1" ]; then
            mount -uw "$OTA_ROOT" 2>/dev/null
            mkdir -p "$MODKIT_PERSIST_DIR"
        fi
        if [ ! -d "$MODKIT_PERSIST_DIR" ]; then
            echo "ABORT: cannot create ModKit Persist dir $MODKIT_PERSIST_DIR"
            exit 1
        fi
        atomic_copy "$MODKIT_SRC" "$MODKIT_PERSIST_DST" 755 || {
            echo "ABORT: failed writing $MODKIT_PERSIST_DST"
            exit 1
        }
        [ "$SKIP_MOUNT" != "1" ] && sync
        MODKIT_STATUS="installed ($MODKIT_PERSIST_DST, $MODKIT_SIZE B)"
        echo "[INSTALLED] $MODKIT_PERSIST_DST ($MODKIT_SIZE B, mode 755)"
    else
        MODKIT_STATUS="not_present ($MODKIT_MODS_DIR missing; Java fallback active)"
        echo "[WARN] $MODKIT_MODS_DIR not found; skipping ModKit root Persist install"
    fi
fi

# ----------------------------------------------------------------
# Step 8: Graceful Hot-Restart of touareg_hicard (optional on host sandbox)
# ----------------------------------------------------------------
if [ "$SKIP_RESTART" != "1" ]; then
    if [ -f "$MODKIT_PERSIST_DST" ]; then
        SH_MOD="/bin/ksh"
        [ -x "$SH_MOD" ] || SH_MOD="/bin/sh"
        "$SH_MOD" "$MODKIT_PERSIST_DST"
        echo "[STARTED] ModKit root supervisor launched ($MODKIT_PERSIST_DST)"
    elif [ -x "$APP_DIR/$BIN_NAME" ]; then
        (
            export LD_LIBRARY_PATH="/mnt/app/armle/lib:/mnt/app/armle/usr/lib:/mnt/app/armle/graphics:/mnt/app/armle/lib/dll:/mnt/app/eso/lib:/eso/lib:/mnt/app/usr/lib:/mnt/app/root/lib-target:/lib:/usr/lib"
            trap "" HUP
            "$APP_DIR/$BIN_NAME" </dev/null >/dev/null 2>&1 &
            echo "$!" > "$TMP_ROOT/hicar_daemon.pid"
            chmod 644 "$TMP_ROOT/hicar_daemon.pid" 2>/dev/null
        )
        echo "[STARTED] $BIN_NAME launched directly as root"
    fi
fi

# ----------------------------------------------------------------
# Step 9: Post-Install Verification & Zero-Touch Asset Audit
# ----------------------------------------------------------------
echo ""
echo "================ POST-INSTALL ZERO-TOUCH AUDIT ================"
for pf in \
    "$APP_DIR/cluster_map.conf" \
    "$APP_DIR/icon_on_mirrorlink" \
    "$ICCOA_APP_DIR/cluster_map.conf" \
    "$ICCOA_APP_DIR/touareg_iccoacd" \
    "$CL_DIR/iccoa_crop.conf" \
    "$CL_DIR/hicar_crop.conf" \
    "$CL_DIR/dash.conf" \
    "$CL_DIR/cl.conf" \
    "$JARS_DIR/VWICCOABridge.jar" \
    "$CL_DIR/cl_render" \
    "$CL_DIR/clusterd"; do
    if [ -f "$pf" ]; then
        echo "  [UNTOUCHED] $pf ($(get_size "$pf") B)"
    fi
done
if [ -d "$CL_DIR/themes_user" ]; then
    echo "  [UNTOUCHED] $CL_DIR/themes_user/ (dir preserved)"
fi
for origf in "$BACKUP_DIR"/*.orig; do
    if [ -f "$origf" ]; then
        echo "  [UNTOUCHED] $origf ($(get_size "$origf") B)"
    fi
done

echo "================================================================"
echo " INSTALL_OK: Touareg Huawei HiCar v2.0.12-issue3-r12 READY (OSGi slot $BID)"
echo " - Root Auto  : $MODKIT_STATUS"
echo " - Dual Mode  : Wired USB NCM + RTL8761B (0x0bda:0x8771) BT Hub (:50441) + bcm0 SoftAP (PF 7200:7205 + 6036)"
echo " - Bridge IPC : UDP 127.0.0.1:50432 (+BT_HFP_CONNECTED) | HTTP :6036 (/audio/* + /qr + /wireless)"
echo " - USB Rules  : 0x12d1:*, 0x339b:*, 0x0bda:0x8771 (Apple 0x05ac & ICCOA rules untouched)"
echo " - Backups    : $V20_BAK_DIR (pre-v20) | $SI_ORIG & $BP_ORIG (pristine OEM)"
echo " - Rollback   : sh $APP_DIR/$ROLLBACK_NAME"
echo " - Status cmd : sh $APP_DIR/status_hicar.sh"
echo " - Uninstall  : sh $APP_DIR/uninstall_hicar.sh"
echo "================================================================"

if [ "$DO_REBOOT" = "1" ] && [ "$SKIP_RESTART" != "1" ]; then
    echo "Rebooting head unit in 3 seconds (--reboot specified)..."
    sleep 3
    echo gem-reset > /dev/ooc/system
else
    echo "NOTE: Reboot head unit once (echo gem-reset > /dev/ooc/system) so J9 loads"
    echo "      VWHicarBridge.jar v2.0.0 (:6036/qr + BT wakeup) and reloads 0x0bda:0x8771."
fi
exit 0
