#!/bin/sh
# Touareg CR7 (MH2p_CN_VWG36_P2878 / QNX 6.6) Huawei HiCar v2.0.14 One-Click Atomic Rollback
# Restores pre-v2.0.0 (v1.2.x) touareg_hicard, VWHicarBridge.jar, smartphone_integrator.json
# (and status_hicar.sh / uninstall_hicar.sh if backed up) atomically from
# /mnt/persist_new/backup/hicar_pre_v20/, remounts RO, and restarts the service.
#
# Strict P2878 QNX 6.6 Safety Rules:
#   1. Pure POSIX sh + awk only (ZERO bashisms, ZERO sed -i/mktemp/dirname/tr/wc/curl/nc).
#   2. Strict Unix LF (CR=0); ZERO /tmp subdirectories; ZERO mv/ln inside /tmp.
#   3. Audits backup ELF magic, JAR ZIP magic, SI JSON anchor, SIZE & SHA-256 BEFORE any Flash write.
#   4. Always runs sync && mount -ur (including every error branch via EXIT/INT/TERM/HUP trap).
#   5. Strictly ZERO-TOUCH on existing assets:
#      cluster_map.conf, icon_on_mirrorlink, iccoa_crop.conf, hicar_crop.conf, dash.conf, cl.conf,
#      VWICCOABridge.jar, bundles.properties (slot 111), themes_user/, cl_render, clusterd,
#      touareg_iccoacd, *.orig, and hicar_pre_v20/ backup directory itself.

export PATH=/sbin:/usr/sbin:/bin:/usr/bin:/mnt/app/armle/sbin:/mnt/app/armle/usr/sbin:/mnt/app/armle/bin:/mnt/app/armle/usr/bin:$PATH

# Sandbox overrides for host E2E verification (defaults = real MH2p QNX 6.6 paths)
APP_ROOT="${HICAR20_APP_ROOT:-/mnt/app}"
SYS_ROOT="${HICAR20_SYS_ROOT:-/mnt/system}"
PERSIST_ROOT="${HICAR20_PERSIST_ROOT:-/mnt/persist_new}"
OTA_ROOT="${HICAR20_OTA_ROOT:-/mnt/ota}"
TMP_ROOT="${HICAR20_TMP_ROOT:-/tmp}"
SKIP_MOUNT="${HICAR20_SKIP_MOUNT:-0}"
SKIP_RESTART="${HICAR20_SKIP_RESTART:-0}"

APP_DIR="$APP_ROOT/eso/bin/apps/touareg_hicar"
ICCOA_APP_DIR="$APP_ROOT/eso/bin/apps/touareg_iccoa"
CL_DIR="$APP_ROOT/eso/bin/apps/cluster"
JARS_DIR="$APP_ROOT/eso/hmi/lsd/jars"
BP_FILE="$APP_ROOT/eso/hmi/lsd/config/bundles.properties"
SI_JSON="$SYS_ROOT/etc/eso/production/smartphone_integrator.json"
BACKUP_DIR="$PERSIST_ROOT/backup"
V20_BAK_DIR="$BACKUP_DIR/hicar_pre_v20"
MODKIT_PERSIST="$OTA_ROOT/modkit/Mods/VW_HiCar/Persist/install.sh"

JAR_NAME="VWHicarBridge.jar"
BIN_NAME="touareg_hicard"

DO_REBOOT=0
for arg in "$@"; do
    case "$arg" in
        --no-reboot) DO_REBOOT=0 ;;
        --reboot)    DO_REBOOT=1 ;;
        -h|--help)
            echo "Usage: sh $0 [--no-reboot|--reboot]"
            echo "  --no-reboot : (default) atomically restore pre-v2.0 assets & hot-restart daemon"
            echo "  --reboot    : reboot head unit via gem-reset after rollback"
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
        echo "ABORT: size mismatch after restoring $_dst (got=$_got_sz exp=$_exp_sz)"
        return 1
    fi
    return 0
}

echo "================================================================"
echo " Touareg CR7 (MH2p P2878) Huawei HiCar v2.0.14 Atomic Rollback"
echo " Backup source : $V20_BAK_DIR"
echo " Target app    : $APP_DIR"
echo " Target JAR    : $JARS_DIR/$JAR_NAME"
echo " Target system : $SI_JSON"
echo "================================================================"

# ----------------------------------------------------------------
# Step 0: Pre-Rollback Backup Integrity Audit (ZERO Flash writes)
# ----------------------------------------------------------------
echo "[STEP 0] Auditing pre-v2.0.0 backups at $V20_BAK_DIR..."

if [ ! -d "$V20_BAK_DIR" ]; then
    echo "ABORT: backup directory not found: $V20_BAK_DIR"
    exit 1
fi

if [ ! -f "$V20_BAK_DIR/smartphone_integrator.json" ] || [ ! -s "$V20_BAK_DIR/smartphone_integrator.json" ]; then
    echo "ABORT: missing or empty backup: $V20_BAK_DIR/smartphone_integrator.json"
    exit 1
fi
if ! awk '/"ignoredDeviceList"[ \t]*:/ { found = 1; exit } END { exit(found ? 0 : 1) }' "$V20_BAK_DIR/smartphone_integrator.json"; then
    echo "ABORT: backup $V20_BAK_DIR/smartphone_integrator.json lacks ignoredDeviceList anchor"
    exit 1
fi

HAD_PREV_BIN=1
HAD_PREV_JAR=1
if [ -f "$V20_BAK_DIR/MANIFEST.pre_v20" ]; then
    MAN_BIN=$(awk -F= '/^had_prev_bin=/ { print $2; exit }' "$V20_BAK_DIR/MANIFEST.pre_v20")
    MAN_JAR=$(awk -F= '/^had_prev_jar=/ { print $2; exit }' "$V20_BAK_DIR/MANIFEST.pre_v20")
    [ "$MAN_BIN" = "0" ] && HAD_PREV_BIN=0
    [ "$MAN_JAR" = "0" ] && HAD_PREV_JAR=0
fi

if [ -f "$V20_BAK_DIR/$BIN_NAME" ]; then
    if [ ! -s "$V20_BAK_DIR/$BIN_NAME" ] || ! is_qnx_armv7_elf "$V20_BAK_DIR/$BIN_NAME"; then
        echo "ABORT: corrupt ELF backup: $V20_BAK_DIR/$BIN_NAME"
        exit 1
    fi
    HAD_PREV_BIN=1
elif [ "$HAD_PREV_BIN" != "0" ]; then
    echo "ABORT: missing pre-v20 binary backup: $V20_BAK_DIR/$BIN_NAME"
    exit 1
fi

if [ -f "$V20_BAK_DIR/$JAR_NAME" ]; then
    if [ ! -s "$V20_BAK_DIR/$JAR_NAME" ] || ! is_zip_jar "$V20_BAK_DIR/$JAR_NAME"; then
        echo "ABORT: corrupt JAR backup: $V20_BAK_DIR/$JAR_NAME"
        exit 1
    fi
    HAD_PREV_JAR=1
elif [ "$HAD_PREV_JAR" != "0" ]; then
    echo "ABORT: missing pre-v20 JAR backup: $V20_BAK_DIR/$JAR_NAME"
    exit 1
fi

if [ -f "$V20_BAK_DIR/MANIFEST.pre_v20" ]; then
    VER_SZ=0
    VER_SHA=0
    while read -r kind val fname; do
        [ -z "$kind" ] && continue
        case "$kind" in
            \#*|had_prev_bin=*|had_prev_jar=*) continue ;;
            SIZE)
                if [ ! -f "$V20_BAK_DIR/$fname" ]; then
                    echo "ABORT: manifest backup file missing: $V20_BAK_DIR/$fname"
                    exit 1
                fi
                gsz=$(get_size "$V20_BAK_DIR/$fname")
                if [ "$gsz" != "$val" ]; then
                    echo "ABORT: backup size mismatch for $fname (got=$gsz exp=$val)"
                    exit 1
                fi
                VER_SZ=$((VER_SZ + 1))
                ;;
            SHA256)
                if [ -n "$SHA_TOOL" ] && [ -f "$V20_BAK_DIR/$fname" ]; then
                    exp_low=$(echo "$val" | awk '{print tolower($1)}')
                    got_low=$(calc_sha256 "$V20_BAK_DIR/$fname")
                    if [ -z "$got_low" ] || [ "$got_low" != "$exp_low" ]; then
                        echo "ABORT: backup SHA-256 mismatch for $fname (got=${got_low:-empty} exp=$exp_low)"
                        exit 1
                    fi
                    VER_SHA=$((VER_SHA + 1))
                fi
                ;;
        esac
    done < "$V20_BAK_DIR/MANIFEST.pre_v20"
    echo "[VERIFY OK] Backup manifest passed (sizes=$VER_SZ sha256=$VER_SHA tool=${SHA_TOOL:-none})"
else
    echo "[VERIFY OK] Backup ELF/JAR/anchor checks passed"
fi

# ----------------------------------------------------------------
# Step 1: Gracefully Stop Running v2.0.0 HiCar Supervisor & Daemon
# ----------------------------------------------------------------
if [ "$SKIP_RESTART" != "1" ]; then
    echo "[STEP 1] Gracefully stopping running touareg_hicard..."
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
    fi
    rm -f "$TMP_ROOT/hicar_root_sup.pid" "$TMP_ROOT/hicar_daemon.pid" \
          "$TMP_ROOT/touareg_bt_hub.port" "$TMP_ROOT/hicar_wireless_info.json" \
          "$TMP_ROOT/hicar_pf.conf" "$TMP_ROOT/hicar_pf_err.txt" 2>/dev/null
fi

# ----------------------------------------------------------------
# Step 2: Atomically Restore smartphone_integrator.json on /mnt/system
# ----------------------------------------------------------------
echo "[STEP 2] Restoring $SI_JSON atomically from $V20_BAK_DIR..."
RESTORED=0

if command -v cmp >/dev/null 2>&1 && cmp -s "$V20_BAK_DIR/smartphone_integrator.json" "$SI_JSON"; then
    echo "[UNCHANGED] $SI_JSON already matches pre-v20 backup ($SYS_ROOT untouched)"
else
    mount_sys_rw
    atomic_copy "$V20_BAK_DIR/smartphone_integrator.json" "$SI_JSON" 644
    SI_RC=$?
    mount_sys_ro
    if [ "$SI_RC" -ne 0 ]; then
        echo "ABORT: failed restoring $SI_JSON ($SYS_ROOT remounted RO)"
        exit 1
    fi
    echo "[RESTORED] $SI_JSON ($(get_size "$SI_JSON") B, $SYS_ROOT remounted RO)"
fi
RESTORED=$((RESTORED + 1))

# ----------------------------------------------------------------
# Step 3: Atomically Restore touareg_hicard, VWHicarBridge.jar & scripts on /mnt/app
# ----------------------------------------------------------------
echo "[STEP 3] Restoring pre-v20 binary, JAR & scripts under $APP_ROOT..."
mount_app_rw
mkdir -p "$APP_DIR" "$JARS_DIR" || {
    mount_app_ro
    echo "ABORT: cannot access $APP_DIR or $JARS_DIR"
    exit 1
}

if [ -f "$V20_BAK_DIR/$BIN_NAME" ]; then
    atomic_copy "$V20_BAK_DIR/$BIN_NAME" "$APP_DIR/$BIN_NAME" 755 || { mount_app_ro; exit 1; }
    echo "[RESTORED] $APP_DIR/$BIN_NAME ($(get_size "$APP_DIR/$BIN_NAME") B)"
    RESTORED=$((RESTORED + 1))
elif [ "$HAD_PREV_BIN" = "0" ]; then
    rm -f "$APP_DIR/$BIN_NAME"
    echo "[REMOVED] $APP_DIR/$BIN_NAME (no pre-v20 binary existed prior to upgrade)"
fi

if [ -f "$V20_BAK_DIR/$JAR_NAME" ]; then
    atomic_copy "$V20_BAK_DIR/$JAR_NAME" "$JARS_DIR/$JAR_NAME" 644 || { mount_app_ro; exit 1; }
    echo "[RESTORED] $JARS_DIR/$JAR_NAME ($(get_size "$JARS_DIR/$JAR_NAME") B)"
    RESTORED=$((RESTORED + 1))
elif [ "$HAD_PREV_JAR" = "0" ]; then
    rm -f "$JARS_DIR/$JAR_NAME"
    echo "[REMOVED] $JARS_DIR/$JAR_NAME (no pre-v20 JAR existed prior to upgrade)"
fi

for helper in status_hicar.sh uninstall_hicar.sh; do
    if [ -f "$V20_BAK_DIR/$helper" ]; then
        atomic_copy "$V20_BAK_DIR/$helper" "$APP_DIR/$helper" 755 || { mount_app_ro; exit 1; }
        echo "[RESTORED] $APP_DIR/$helper ($(get_size "$APP_DIR/$helper") B)"
        RESTORED=$((RESTORED + 1))
    fi
done

mount_app_ro
echo "[MOUNT OK] sync completed and $APP_ROOT remounted read-only"

# ----------------------------------------------------------------
# Step 4: Restart Restored touareg_hicard
# ----------------------------------------------------------------
if [ "$SKIP_RESTART" != "1" ]; then
    echo "[STEP 4] Restarting restored touareg_hicard..."
    if [ -f "$APP_DIR/disable" ]; then
        echo "[NOTE] $APP_DIR/disable present; skipping automatic launch"
    elif [ -f "$MODKIT_PERSIST" ] && [ -x "$APP_DIR/$BIN_NAME" ]; then
        SH_MOD="/bin/ksh"
        [ -x "$SH_MOD" ] || SH_MOD="/bin/sh"
        "$SH_MOD" "$MODKIT_PERSIST"
        echo "[STARTED] ModKit root supervisor launched ($MODKIT_PERSIST)"
    elif [ -x "$APP_DIR/$BIN_NAME" ]; then
        (
            export LD_LIBRARY_PATH="/mnt/app/armle/lib:/mnt/app/armle/usr/lib:/mnt/app/armle/graphics:/mnt/app/armle/lib/dll:/mnt/app/eso/lib:/eso/lib:/mnt/app/usr/lib:/mnt/app/root/lib-target:/lib:/usr/lib"
            trap "" HUP
            "$APP_DIR/$BIN_NAME" </dev/null >/dev/null 2>&1 &
            echo "$!" > "$TMP_ROOT/hicar_daemon.pid"
            chmod 644 "$TMP_ROOT/hicar_daemon.pid" 2>/dev/null
        )
        echo "[STARTED] Restored $BIN_NAME launched directly as root"
    fi
fi

# ----------------------------------------------------------------
# Step 5: Post-Rollback Verification & Zero-Touch Asset Audit
# ----------------------------------------------------------------
echo ""
echo "================ POST-ROLLBACK VERIFICATION ================"
for vf in "$APP_DIR/$BIN_NAME" "$JARS_DIR/$JAR_NAME" "$SI_JSON"; do
    if [ -f "$vf" ]; then
        vsz=$(get_size "$vf")
        if [ -n "$SHA_TOOL" ]; then
            vsha=$(calc_sha256 "$vf")
            echo "  [OK] $vf ($vsz B | sha256=$vsha)"
        else
            echo "  [OK] $vf ($vsz B)"
        fi
    fi
done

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
    "$BP_FILE" \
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
echo " ROLLBACK_HICAR_V20_OK: Restored $RESTORED pre-v2.0.0 asset(s) from $V20_BAK_DIR"
echo " - Backups preserved intact at $V20_BAK_DIR"
echo "================================================================"

if [ "$DO_REBOOT" = "1" ] && [ "$SKIP_RESTART" != "1" ]; then
    echo "Rebooting head unit in 3 seconds (--reboot specified)..."
    sleep 3
    echo gem-reset > /dev/ooc/system
else
    echo "NOTE: Reboot head unit (echo gem-reset > /dev/ooc/system) so J9 reloads"
    echo "      the restored pre-v2.0 VWHicarBridge.jar and smartphone_integrator.json."
fi
exit 0
