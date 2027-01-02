#!/bin/sh
# Touareg CR7 (MH2p_CN_VWG36_P2878 / QNX 6.6) Huawei HiCar One-Click Safe Uninstaller v2.0.14
# Cleanly stops ModKit root supervisor & touareg_hicard, removes ModKit Persist hook,
# surgically removes Huawei/Honor USB rules (0x12d1:*, 0x339b:*) and (when ICCOA is NOT
# coexisting) 0x0bda:0x8771 without touching coexisting ICCOA rules or Apple 0x05ac,
# surgically removes VWHicarBridge OSGi slot (never touching VWICCOABridge slot 111),
# and cleans /tmp/hicar_* & /tmp/touareg_bt_hub.port.
# Options:
#   --purge-keys            Also delete pairing keys in /mnt/persist_new/vw_hicar (kept by default)
#   --restore-orig          Force full restoration of smartphone_integrator.json.orig & bundles.properties.orig
#   --restore-orig-bundles  Restore full bundles.properties.orig instead of surgical slot removal
#   --no-reboot             Skip automatic gem-reset reboot

export PATH=/sbin:/usr/sbin:/bin:/usr/bin:/mnt/app/armle/sbin:/mnt/app/armle/usr/sbin:/mnt/app/armle/bin:/mnt/app/armle/usr/bin:$PATH

APP_ROOT="${HICAR20_APP_ROOT:-/mnt/app}"
SYS_ROOT="${HICAR20_SYS_ROOT:-/mnt/system}"
PERSIST_ROOT="${HICAR20_PERSIST_ROOT:-/mnt/persist_new}"
OTA_ROOT="${HICAR20_OTA_ROOT:-/mnt/ota}"
TMP_ROOT="${HICAR20_TMP_ROOT:-/tmp}"
SKIP_MOUNT="${HICAR20_SKIP_MOUNT:-0}"
SKIP_RESTART="${HICAR20_SKIP_RESTART:-0}"

SI_JSON="$SYS_ROOT/etc/eso/production/smartphone_integrator.json"
BP_FILE="$APP_ROOT/eso/hmi/lsd/config/bundles.properties"
JARS_DIR="$APP_ROOT/eso/hmi/lsd/jars"
APP_DIR="$APP_ROOT/eso/bin/apps/touareg_hicar"
ICCOA_APP_DIR="$APP_ROOT/eso/bin/apps/touareg_iccoa"
PERSIST_DIR="$PERSIST_ROOT/vw_hicar"
BACKUP_DIR="$PERSIST_ROOT/backup"
MODKIT_APP_DIR="$OTA_ROOT/modkit/Mods/VW_HiCar"

SI_ORIG="$BACKUP_DIR/smartphone_integrator.json.orig"
BP_ORIG="$BACKUP_DIR/bundles.properties.orig"
BNAME="VWHicarBridge"

PURGE_KEYS=0
RESTORE_ORIG=0
RESTORE_ORIG_BP=0
NO_REBOOT=0

for arg in "$@"; do
    case "$arg" in
        --purge-keys)           PURGE_KEYS=1 ;;
        --restore-orig)         RESTORE_ORIG=1; RESTORE_ORIG_BP=1 ;;
        --restore-orig-bundles) RESTORE_ORIG_BP=1 ;;
        --no-reboot)            NO_REBOOT=1 ;;
    esac
done

SYS_RW=0
APP_RW=0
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
    [ -n "$STAGE_SI" ] && [ -f "$STAGE_SI" ] && rm -f "$STAGE_SI" 2>/dev/null
    [ -n "$STAGE_BP" ] && [ -f "$STAGE_BP" ] && rm -f "$STAGE_BP" 2>/dev/null
    [ "$SYS_RW" = "1" ] && mount_sys_ro
    [ "$APP_RW" = "1" ] && mount_app_ro
}

trap 'cleanup_on_exit' EXIT
trap 'cleanup_on_exit; exit 130' INT TERM HUP

read_pid_file() {
    [ -f "$1" ] || return 1
    awk 'NR==1 {gsub(/[^0-9]/, "", $0); print $0}' "$1" 2>/dev/null
}

extract_ign_sig() {
    awk '
    BEGIN { in_ign = 0 }
    /"ignoredDeviceList"[ \t]*:[ \t]*\[/ {
        if ($0 ~ /\[[ \t]*\]/) next
        in_ign = 1; next
    }
    in_ign == 1 && /^[ \t]*\][ \t]*,?[ \t]*$/ { in_ign = 0; next }
    in_ign == 1 {
        if ($0 ~ /^[ \t]*##/) next
        line = tolower($0)
        while (match(line, /"[^"]+"/)) {
            tok = substr(line, RSTART, RLENGTH)
            print tok
            line = substr(line, RSTART + RLENGTH)
        }
    }
    ' "$1" 2>/dev/null
}

echo "================================================================"
echo " Touareg CR7 (P2878) Huawei HiCar Uninstaller v2.0.14"
echo "================================================================"

# Detect whether ICCOA CarLink coexists (if so, keep 0x0bda:0x8771 for wireless ICCOA!)
ICCOA_COEXIST=0
if [ -f "$JARS_DIR/VWICCOABridge.jar" ] || [ -f "$ICCOA_APP_DIR/touareg_iccoacd" ]; then
    ICCOA_COEXIST=1
fi

# ----------------------------------------------------------------
# Step 1: Gracefully stop hicar_root_sup FIRST, then touareg_hicard
# ----------------------------------------------------------------
if [ "$SKIP_RESTART" != "1" ]; then
    touch "$TMP_ROOT/hicar_stop" "$TMP_ROOT/hicar_touch_off" "$TMP_ROOT/hicar_native59_disable" 2>/dev/null

    if [ -f "$TMP_ROOT/hicar_root_sup.pid" ]; then
        SPID=$(read_pid_file "$TMP_ROOT/hicar_root_sup.pid")
        if [ -n "$SPID" ] && [ "$SPID" -gt 1 ] 2>/dev/null && [ -d "/proc/$SPID" ]; then
            echo "[STOP] Sending SIGTERM to hicar_root_sup (pid=$SPID)"
            kill -TERM "$SPID" 2>/dev/null
        fi
    fi

    if [ -f "$TMP_ROOT/hicar_daemon.pid" ]; then
        DPID=$(read_pid_file "$TMP_ROOT/hicar_daemon.pid")
        if [ -n "$DPID" ] && [ "$DPID" -gt 1 ] 2>/dev/null && [ -d "/proc/$DPID" ]; then
            echo "[STOP] Sending SIGTERM to touareg_hicard (pid=$DPID)"
            kill -TERM "$DPID" 2>/dev/null
        fi
    fi
    if command -v slay >/dev/null 2>&1; then
        slay -s TERM touareg_hicard 2>/dev/null
    fi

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

# ----------------------------------------------------------------
# Step 2: Remove ModKit Root Persist autostart hook (/mnt/ota/modkit/Mods/VW_HiCar)
# ----------------------------------------------------------------
if [ -d "$MODKIT_APP_DIR" ]; then
    rm -rf "$MODKIT_APP_DIR"
    [ "$SKIP_MOUNT" != "1" ] && sync
    echo "[REMOVED] $MODKIT_APP_DIR (ModKit root Persist hook cleanly removed)"
else
    echo "[INFO] $MODKIT_APP_DIR not present"
fi

# ----------------------------------------------------------------
# Step 3: Clean smartphone_integrator.json (coexistence-safe!)
#         Strips 0x12d1:* and 0x339b:*; preserves 0x0bda:0x8771 if ICCOA coexists.
# ----------------------------------------------------------------
if [ "$RESTORE_ORIG" = "1" ] && [ -f "$SI_ORIG" ] && [ -s "$SI_ORIG" ]; then
    echo "[RESTORE] --restore-orig specified -> restoring $SI_JSON from $SI_ORIG"
    mount_sys_rw
    cp "$SI_ORIG" "$SI_JSON.new" && chmod 644 "$SI_JSON.new" && mv -f "$SI_JSON.new" "$SI_JSON"
    mount_sys_ro
    echo "[RESTORED] $SI_JSON ($SYS_ROOT remounted RO)"
elif [ -f "$SI_JSON" ]; then
    ORIG_SI_CMTS=$(awk '/^[ \t]*##/ {c++} END {print c+0}' "$SI_JSON")
    mkdir -p "$BACKUP_DIR" 2>/dev/null
    if [ -d "$BACKUP_DIR" ]; then
        STAGE_SI="$BACKUP_DIR/hicar_si_un.stage.$$"
    else
        STAGE_SI="$TMP_ROOT/hicar_si_un_new"
    fi
    rm -f "$STAGE_SI"
    STRIP_RTL=1
    [ "$ICCOA_COEXIST" = "1" ] && STRIP_RTL=0

    awk -v strip_rtl="$STRIP_RTL" '
    BEGIN { in_ign = 0; buf_n = 0 }
    /"ignoredDeviceList"[ \t]*:[ \t]*\[/ {
        line = $0; sub(/\r$/, "", line)
        if (line ~ /\[[ \t]*\]/) {
            print line
            next
        }
        print line
        in_ign = 1; buf_n = 0
        next
    }
    in_ign == 1 {
        line = $0; sub(/\r$/, "", line)
        if (line ~ /^[ \t]*\][ \t]*,?[ \t]*$/) {
            last_idx = 0
            for (i = 1; i <= buf_n; i++) {
                if (buf[i] !~ /^[ \t]*##/ && buf[i] ~ /"[^"]+"/) last_idx = i
            }
            if (last_idx > 0) sub(/,[ \t]*$/, "", buf[last_idx])
            for (i = 1; i <= buf_n; i++) print buf[i]
            print line
            in_ign = 0
            next
        }
        low = tolower(line)
        if (line !~ /^[ \t]*##/) {
            if (index(low, "\"0x12d1:*\"") > 0 || index(low, "\"0x339b:*\"") > 0) next
            if (strip_rtl == 1 && index(low, "\"0x0bda:0x8771\"") > 0) next
        }
        buf[++buf_n] = line
        next
    }
    { line = $0; sub(/\r$/, "", line); print line }
    ' "$SI_JSON" > "$STAGE_SI"

    NEW_SI_CMTS=$(awk '/^[ \t]*##/ {c++} END {print c+0}' "$STAGE_SI" 2>/dev/null)
    if [ -s "$STAGE_SI" ] && [ "$NEW_SI_CMTS" = "$ORIG_SI_CMTS" ]; then
        USE_ORIG=0
        if [ -f "$SI_ORIG" ] && [ -s "$SI_ORIG" ]; then
            SIG_NEW=$(extract_ign_sig "$STAGE_SI")
            SIG_ORIG=$(extract_ign_sig "$SI_ORIG")
            if [ "$SIG_NEW" = "$SIG_ORIG" ]; then
                USE_ORIG=1
            fi
        fi

        if [ "$USE_ORIG" = "1" ]; then
            echo "[RESTORE] No coexisting custom USB rules detected -> restoring pristine $SI_ORIG"
            mount_sys_rw
            cp "$SI_ORIG" "$SI_JSON.new" && chmod 644 "$SI_JSON.new" && mv -f "$SI_JSON.new" "$SI_JSON"
            mount_sys_ro
            echo "[RESTORED] $SI_JSON from $SI_ORIG ($SYS_ROOT remounted RO)"
        elif command -v cmp >/dev/null 2>&1 && cmp -s "$STAGE_SI" "$SI_JSON"; then
            echo "[UNCHANGED] No HiCar rules present in $SI_JSON ($SYS_ROOT untouched)"
        else
            if [ "$ICCOA_COEXIST" = "1" ]; then
                echo "[CLEAN] ICCOA coexists -> removing ONLY 0x12d1:* & 0x339b:* (preserving ICCOA + 0x0bda:0x8771)"
            else
                echo "[CLEAN] Removing 0x12d1:*, 0x339b:*, and 0x0bda:0x8771 while preserving all other rules"
            fi
            mount_sys_rw
            cp "$STAGE_SI" "$SI_JSON.new" && chmod 644 "$SI_JSON.new" && mv -f "$SI_JSON.new" "$SI_JSON"
            mount_sys_ro
            echo "[CLEANED] Updated $SI_JSON ($SYS_ROOT remounted RO)"
        fi
    else
        echo "[WARN] Surgical awk check skipped for $SI_JSON (comment count mismatch or empty output)"
    fi
    rm -f "$STAGE_SI"
    STAGE_SI=""
fi

# ----------------------------------------------------------------
# Step 4: Remove VWHicarBridge from bundles.properties & /mnt/app
# ----------------------------------------------------------------
mount_app_rw

if [ "$RESTORE_ORIG_BP" = "1" ] && [ -f "$BP_ORIG" ] && [ -s "$BP_ORIG" ]; then
    echo "[RESTORE] Restoring full $BP_FILE from $BP_ORIG"
    cp "$BP_ORIG" "$BP_FILE.new" && chmod 644 "$BP_FILE.new" && mv -f "$BP_FILE.new" "$BP_FILE"
elif [ -f "$BP_FILE" ]; then
    BID=$(awk -v bname="$BNAME" '
    /^Bundle\.Name\.[0-9]+[ \t]*=/ {
        line = $0; sub(/\r$/, "", line)
        p = index(line, "=")
        key = substr(line, 1, p - 1); gsub(/[ \t]+/, "", key)
        val = substr(line, p + 1); gsub(/^[ \t]+|[ \t]+$/, "", val)
        if (val == bname) {
            sub(/^Bundle\.Name\./, "", key)
            print key; exit
        }
    }
    ' "$BP_FILE")
    if [ -n "$BID" ]; then
        echo "[REMOVE] Removing $BNAME from bundles.properties slot $BID (preserving VWICCOABridge & all other bundles)"
        if [ -d "$BACKUP_DIR" ]; then
            STAGE_BP="$BACKUP_DIR/hicar_bp_un.stage.$$"
        else
            STAGE_BP="$TMP_ROOT/hicar_bp_un_new"
        fi
        rm -f "$STAGE_BP"
        awk -v bid="$BID" -v bname="$BNAME" '
        BEGIN { blanks = 0; skipped = 0 }
        /^Bundle\.Startup\.Lateload[ \t]*=/ {
            for (k = 0; k < blanks; k++) print ""
            blanks = 0; skipped = 0
            line = $0; sub(/\r$/, "", line)
            p = index(line, "="); lhs = substr(line, 1, p); rhs = substr(line, p + 1)
            gsub(/[ \t]+/, "", rhs); n = split(rhs, a, ","); out = ""
            for (i = 1; i <= n; i++) {
                if (a[i] != "" && a[i] != bid) out = (out == "" ? a[i] : out "," a[i])
            }
            print lhs " " out; next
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
        }
        ' "$BP_FILE" > "$STAGE_BP"
        LATE_PRESENT=$(awk '/^Bundle\.Startup\.Lateload[ \t]*=/ {c++} END {print c+0}' "$STAGE_BP")
        if [ "$LATE_PRESENT" = "1" ] && [ -s "$STAGE_BP" ]; then
            cp "$STAGE_BP" "$BP_FILE.new" && chmod 644 "$BP_FILE.new" && mv -f "$BP_FILE.new" "$BP_FILE"
        fi
        rm -f "$STAGE_BP"
        STAGE_BP=""
    else
        echo "[INFO] $BNAME not found in $BP_FILE"
    fi
fi

rm -f "$JARS_DIR/VWHicarBridge.jar"
rm -rf "$APP_DIR"
mount_app_ro
echo "[REMOVED] $JARS_DIR/VWHicarBridge.jar & $APP_DIR ($APP_ROOT remounted RO)"

# ----------------------------------------------------------------
# Step 5: Clean ONLY HiCar runtime flags & BT Hub port (never /tmp/iccoa_* or /tmp/cl_status!)
# ----------------------------------------------------------------
rm -f "$TMP_ROOT/hicar_native59_enable" "$TMP_ROOT/hicar_native59_disable" "$TMP_ROOT/hicar_probe_intercept" \
      "$TMP_ROOT/hicar_probe_raw2" "$TMP_ROOT/hicar_touch_off" "$TMP_ROOT/hicar_probe_rect" \
      "$TMP_ROOT/hicar_dock_autohide" "$TMP_ROOT/hicar_probe_quiet" "$TMP_ROOT/hicar_quiet" "$TMP_ROOT/hicar_require_hb" \
      "$TMP_ROOT/hicar_video_active" "$TMP_ROOT/hicar_udp_port" "$TMP_ROOT/hicar_bigtile_interactive" \
      "$TMP_ROOT/hicar_poweroff_on_clamp15" "$TMP_ROOT/hicar_stop" "$TMP_ROOT/hicar_daemon.pid" \
      "$TMP_ROOT/hicar_root_sup.pid" "$TMP_ROOT/hicar_root_sup.log" "$TMP_ROOT/hicar_persist_launch.log" \
      "$TMP_ROOT/hicar_touch_probe.log" "$TMP_ROOT/hicar_touch_probe.log.1" "$TMP_ROOT/hicar_touch_probe.state" \
      "$TMP_ROOT/hicar_sup_launch.log" "$TMP_ROOT/hicar_debug.log" \
      "$TMP_ROOT/hicar_force_audio_dev" "$TMP_ROOT/hicar_no_audio_wd" "$TMP_ROOT/hicar_no_audio_watchdog" \
      "$TMP_ROOT/hicar_no_ann_heal" "$TMP_ROOT/hicar_no_hfp_yield" "$TMP_ROOT/hicar_no_session_hfp_yield" \
      "$TMP_ROOT/hicar_use_tel6" "$TMP_ROOT/hicar_no_cluster" "$TMP_ROOT/hicar_idr_req" \
      "$TMP_ROOT/hicar_show_mirrorlink" "$TMP_ROOT/hicar_pf.conf" "$TMP_ROOT/hicar_pf_live.conf" \
      "$TMP_ROOT/hicar_pf_fail.conf" "$TMP_ROOT/hicar_pf_err.txt" \
      "$TMP_ROOT/hicar_cluster_map.conf" "$TMP_ROOT/hicar_wireless_info.json" \
      "$TMP_ROOT/touareg_bt_hub.port" "$TMP_ROOT"/hicar_wpactrl_* 2>/dev/null

if [ "$PURGE_KEYS" = "1" ]; then
    rm -rf "$PERSIST_DIR"
    echo "[PURGED] Removed pairing keys directory $PERSIST_DIR"
else
    echo "[KEPT] Pairing keys preserved in $PERSIST_DIR (pass --purge-keys to remove)"
fi

echo "================================================================"
echo " UNINSTALL_OK: Touareg Huawei HiCar v2.0.14 cleanly removed!"
echo "================================================================"

if [ "$NO_REBOOT" = "0" ] && [ "$SKIP_RESTART" != "1" ]; then
    echo "Rebooting head unit in 3 seconds (pass --no-reboot to skip)..."
    sleep 3
    echo gem-reset > /dev/ooc/system
else
    echo "NOTE: --no-reboot specified. Reboot head unit to finish unloading OSGi bundle."
fi
exit 0
