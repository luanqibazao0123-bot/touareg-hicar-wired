#!/bin/sh
# Touareg CR7 (MH2p_CN_VWG36_P2878 / QNX 6.6) Huawei HiCar Read-Only Diagnostics v2.0.14
# 100% backward-compatible with v1.2 status output + v2.0 Wireless Dual-Mode block:
#   - 0BDA:8771 Dual-Mode BT Hub & /tmp/touareg_bt_hub.port
#   - :50441 ICCOA shared proxy & :6036/qr wireless pairing page
#   - /tmp/hicar_wireless_info.json (6-digit PIN & QR URL, NEVER prints any Wi-Fi PSK!)
#   - bcm0 channel / PF 7200:7205 / proj_owner.state
# Pure POSIX sh + awk only (ZERO bashisms, ZERO sed -i/mktemp/dirname/tr/wc/curl/nc).

export PATH=/sbin:/usr/sbin:/bin:/usr/bin:/mnt/app/armle/sbin:/mnt/app/armle/usr/sbin:/mnt/app/armle/bin:/mnt/app/armle/usr/bin:$PATH

APP_ROOT="${HICAR20_APP_ROOT:-/mnt/app}"
SYS_ROOT="${HICAR20_SYS_ROOT:-/mnt/system}"
PERSIST_ROOT="${HICAR20_PERSIST_ROOT:-/mnt/persist_new}"
OTA_ROOT="${HICAR20_OTA_ROOT:-/mnt/ota}"
TMP_ROOT="${HICAR20_TMP_ROOT:-/tmp}"
SKIP_EXEC="${HICAR20_SKIP_EXEC:-0}"

SI_JSON="$SYS_ROOT/etc/eso/production/smartphone_integrator.json"
BP_FILE="$APP_ROOT/eso/hmi/lsd/config/bundles.properties"
JAR_PATH="$APP_ROOT/eso/hmi/lsd/jars/VWHicarBridge.jar"
APP_DIR="$APP_ROOT/eso/bin/apps/touareg_hicar"
BIN_PATH="$APP_DIR/touareg_hicard"
RTL_FW_OVERRIDE="$APP_DIR/rtl8761b_fw.bin"
PERSIST_DIR="$PERSIST_ROOT/vw_hicar"
BACKUP_DIR="$PERSIST_ROOT/backup"
V20_BAK_DIR="$BACKUP_DIR/hicar_pre_v20"
MODKIT_ENTRY="$OTA_ROOT/modkit/modkit_persist.sh"
MODKIT_PERSIST="$OTA_ROOT/modkit/Mods/VW_HiCar/Persist/install.sh"
USB_DEV="/dev/io-usb/io-usb"

read_pid_file() {
    [ -f "$1" ] || return 1
    awk 'NR==1 {gsub(/[^0-9]/, "", $0); print $0}' "$1" 2>/dev/null
}

get_size() {
    [ -f "$1" ] || { echo 0; return 1; }
    ls -l "$1" 2>/dev/null | awk 'NR==1 {print $5+0}'
}

echo "================================================================"
echo " Touareg CR7 Huawei HiCar v2.0.14 Dual-Mode Health & Status"
echo "================================================================"

echo "--- 0. ModKit Root Persist Autostart ---"
[ -f "$MODKIT_ENTRY" ] && echo "  ModKit Entry   : PRESENT ($MODKIT_ENTRY)" || echo "  ModKit Entry   : NOT FOUND ($MODKIT_ENTRY)"
if [ -f "$MODKIT_PERSIST" ]; then
    MP_INFO=$(ls -l "$MODKIT_PERSIST" 2>/dev/null | awk 'NR==1 {print $1 " " $3 ":" $4 " " $5 "B"}')
    echo "  Persist Script : PRESENT ($MODKIT_PERSIST | $MP_INFO)"
else
    echo "  Persist Script : MISSING ($MODKIT_PERSIST)"
fi

if [ -f "$TMP_ROOT/hicar_root_sup.pid" ]; then
    SPID=$(read_pid_file "$TMP_ROOT/hicar_root_sup.pid")
    if [ -n "$SPID" ] && [ -d "/proc/$SPID" ]; then
        SUP_OWNER=$(ls -ld "/proc/$SPID" 2>/dev/null | awk 'NR==1 {print $3 ":" $4}')
        echo "  Root Supervisor: RUNNING (pid=$SPID owner=${SUP_OWNER:-unknown})"
    else
        echo "  Root Supervisor: DEAD (stale pid=${SPID:-empty})"
    fi
else
    echo "  Root Supervisor: NOT RUNNING (no $TMP_ROOT/hicar_root_sup.pid)"
fi
if [ -f "$TMP_ROOT/hicar_persist_launch.log" ]; then
    echo "  Recent persist launch log ($TMP_ROOT/hicar_persist_launch.log, last 5 lines):"
    tail -n 5 "$TMP_ROOT/hicar_persist_launch.log" | awk '{print "    " $0}'
fi
if [ -f "$TMP_ROOT/hicar_root_sup.log" ]; then
    echo "  Recent root_sup log ($TMP_ROOT/hicar_root_sup.log, last 8 lines):"
    tail -n 8 "$TMP_ROOT/hicar_root_sup.log" | awk '{print "    " $0}'
fi

echo ""
echo "--- 1. Daemon Process, UID & Device Permissions ---"
if [ "$SKIP_EXEC" != "1" ] && [ -x "$BIN_PATH" ]; then
    VER_STR=$("$BIN_PATH" --version 2>/dev/null | awk 'NR==1 {print $0}')
    [ -n "$VER_STR" ] && echo "  Binary Version  : $VER_STR"
fi
if [ -f "$TMP_ROOT/hicar_daemon.pid" ]; then
    DPID=$(read_pid_file "$TMP_ROOT/hicar_daemon.pid")
    if [ -n "$DPID" ] && [ -d "/proc/$DPID" ]; then
        DOWNER=$(ls -ld "/proc/$DPID" 2>/dev/null | awk 'NR==1 {print $3}')
        DGROUP=$(ls -ld "/proc/$DPID" 2>/dev/null | awk 'NR==1 {print $4}')
        if [ "$DOWNER" = "root" ] || [ "$DOWNER" = "0" ]; then
            UID_TAG="OK root"
        else
            UID_TAG="WARN non-root (${DOWNER:-unknown}); /dev/io-usb/io-usb requires root"
        fi
        echo "  touareg_hicard  : RUNNING (pid=$DPID owner=${DOWNER:-?}:${DGROUP:-?} [$UID_TAG])"
    else
        echo "  touareg_hicard  : DEAD (stale pid=${DPID:-empty})"
    fi
else
    echo "  touareg_hicard  : NO PID FILE ($TMP_ROOT/hicar_daemon.pid)"
fi
if command -v pidin >/dev/null 2>&1; then
    pidin -p touareg_hicard 2>/dev/null || pidin ar 2>/dev/null | awk '/hicar/ && !/awk/'
fi

echo "  Permissions check:"
[ -e "$USB_DEV" ] && ls -l "$USB_DEV" 2>/dev/null | awk '{print "    USB dev : " $0}' || echo "    USB dev : MISSING ($USB_DEV)"
[ -d "$PERSIST_DIR" ] && ls -ld "$PERSIST_DIR" 2>/dev/null | awk '{print "    Persist : " $0}' || echo "    Persist : MISSING ($PERSIST_DIR)"
for f in "$TMP_ROOT/hicar_root_sup.pid" "$TMP_ROOT/hicar_daemon.pid" "$TMP_ROOT/hicar_debug.log"; do
    if [ -f "$f" ]; then
        ls -l "$f" 2>/dev/null | awk '{print "    Runtime : " $0}'
    fi
done

echo ""
echo "--- 2. USB Devices (Huawei 0x12d1 / Honor 0x339b / BT Hub 0BDA:8771) ---"
if command -v usb >/dev/null 2>&1; then
    RTL_USB=$(usb -v 2>/dev/null | awk '
    BEGIN { in_rtl = 0; hit = ""; dev = ""; prod = "" }
    /Device Address/ { in_rtl = 0; dev = $0; prod = "" }
    /Vendor/ {
        low = tolower($0)
        if (index(low, "0x0bda") > 0 || index(low, "0bda") > 0) in_rtl = 1
    }
    /Product/ {
        if (in_rtl) {
            low = tolower($0)
            if (index(low, "8771") > 0 || index(low, "a725") > 0 || index(low, "877b") > 0 || index(low, "b85b") > 0) {
                prod = $0
                hit = dev " | " prod
            }
        }
    }
    END { print hit }
    ')
    if [ -n "$RTL_USB" ]; then
        echo "  BT Dongle (0BDA:8771): DETECTED ($RTL_USB)"
    else
        echo "  BT Dongle (0BDA:8771): NOT DETECTED (wired-only standby)"
    fi
    usb -v 2>/dev/null | awk '
    /Device Address|Vendor|Product|Class/ { print "  " $0 }
    ' | head -n 40
else
    echo "  'usb' utility not in PATH"
fi

echo ""
echo "--- 3. Installation & Config Health ---"
[ -f "$BIN_PATH" ] && echo "  Binary : PRESENT ($BIN_PATH | $(get_size "$BIN_PATH") B)" || echo "  Binary : MISSING ($BIN_PATH)"
[ -f "$JAR_PATH" ] && echo "  Bridge : PRESENT ($JAR_PATH | $(get_size "$JAR_PATH") B)" || echo "  Bridge : MISSING ($JAR_PATH)"
[ -f "$BACKUP_DIR/smartphone_integrator.json.orig" ] && echo "  SI Bak : OK" || echo "  SI Bak : MISSING"
[ -f "$BACKUP_DIR/bundles.properties.orig" ] && echo "  BP Bak : OK" || echo "  BP Bak : MISSING"
if [ -d "$V20_BAK_DIR" ] && [ -f "$V20_BAK_DIR/smartphone_integrator.json" ]; then
    echo "  v2.0Bk : OK ($V20_BAK_DIR)"
else
    echo "  v2.0Bk : NOT PRESENT ($V20_BAK_DIR)"
fi
if [ -f "$RTL_FW_OVERRIDE" ]; then
    echo "  RTL FW : EXTERNAL OVERRIDE ($RTL_FW_OVERRIDE | $(get_size "$RTL_FW_OVERRIDE") B)"
else
    echo "  RTL FW : EMBEDDED DEFAULT (34,428 B EPATCH in touareg_hicard)"
fi

if [ -f "$BP_FILE" ]; then
    SLOT=$(awk '/^Bundle\.Name\.[0-9]+[ \t]*=[ \t]*VWHicarBridge/ {print $0}' "$BP_FILE")
    echo "  OSGi   : ${SLOT:-NOT REGISTERED}"
    ICCOA_SLOT=$(awk '/^Bundle\.Name\.[0-9]+[ \t]*=[ \t]*VWICCOABridge/ {print $0}' "$BP_FILE")
    [ -n "$ICCOA_SLOT" ] && echo "  Peer   : $ICCOA_SLOT (coexisting cleanly)"
fi

if [ -f "$SI_JSON" ]; then
    SI_STATS=$(awk '
    BEGIN { in_ign = 0; h12 = 0; h33 = 0; rtl = 0; cmts = 0; iccoa = 0 }
    /^[ \t]*##/ { cmts++ }
    /"ignoredDeviceList"[ \t]*:[ \t]*\[/ {
        low = tolower($0)
        if ($0 ~ /\[.*\]/) {
            if (index(low, "\"0x12d1:*\"") > 0) h12++
            if (index(low, "\"0x339b:*\"") > 0) h33++
            if (index(low, "\"0x0bda:0x8771\"") > 0) rtl++
            next
        }
        in_ign = 1
        next
    }
    in_ign == 1 && /^[ \t]*\][ \t]*,?[ \t]*$/ { in_ign = 0; next }
    in_ign == 1 {
        if ($0 ~ /^[ \t]*##/) next
        low = tolower($0)
        if (index(low, "\"0x12d1:*\"") > 0) h12++
        if (index(low, "\"0x339b:*\"") > 0) h33++
        if (index(low, "\"0x0bda:0x8771\"") > 0) rtl++
        if (index(low, "\"0x04e8:*\"") > 0 || index(low, "\"0x18d1:0x2d00\"") > 0 ||
            index(low, "\"0x18d1:0x2d01\"") > 0 || index(low, "\"0x18d1:0x2d04\"") > 0 ||
            index(low, "\"0x18d1:0x2d05\"") > 0 || index(low, "\"0x22d9:*\"") > 0 ||
            index(low, "\"0x2a70:*\"") > 0 || index(low, "\"0x2ae5:*\"") > 0 ||
            index(low, "\"0x2717:*\"") > 0 || index(low, "\"0x2d95:*\"") > 0 ||
            index(low, "\"0x2a45:*\"") > 0 || index(low, "\"0x29a9:*\"") > 0 ||
            index(low, "\"0x351d:*\"") > 0 || index(low, "\"0x19d2:*\"") > 0 ||
            index(low, "\"0x17ef:*\"") > 0) iccoa++
    }
    END { print (h12 + h33) + 0, cmts + 0, rtl + 0, iccoa + 0 }
    ' "$SI_JSON")
    set -- $SI_STATS
    SI_CNT="$1"; CMT_CNT="$2"; RTL_CNT="$3"; ICCOA_CNT="$4"
    echo "  SI JSON: ignoredDeviceList HiCar rules=$SI_CNT/2, 0x0bda:0x8771=$RTL_CNT/1, ##_comments=$CMT_CNT, iccoa_rules=$ICCOA_CNT"
fi

echo ""
echo "--- 4. Persistence & Disk Space ---"
ls -la "$PERSIST_DIR" 2>/dev/null || echo "  $PERSIST_DIR missing"
[ -f "$PERSIST_DIR/last_peer_bt.txt" ] && echo "  Auto-Dial Peer : PRESENT ($PERSIST_DIR/last_peer_bt.txt)" || echo "  Auto-Dial Peer : not paired yet"
df -k "$PERSIST_ROOT" "$OTA_ROOT" "$APP_ROOT" 2>/dev/null

echo ""
echo "--- 5. Runtime Flags ($TMP_ROOT/hicar_*) & Coexistence Signals ---"
ls -la "$TMP_ROOT"/hicar_* 2>/dev/null || echo "  (none)"
if [ -f "$TMP_ROOT/cl_status" ]; then
    echo "  $TMP_ROOT/cl_status         : $(cat "$TMP_ROOT/cl_status")"
fi
[ -f "$TMP_ROOT/iccoa_video_active" ] && echo "  [PEER] $TMP_ROOT/iccoa_video_active PRESENT (HiCar yielding [16,59])"
[ -f "$TMP_ROOT/hicar_no_cluster" ] && echo "  [SWITCH] $TMP_ROOT/hicar_no_cluster PRESENT"
[ -f "$TMP_ROOT/hicar_no_ann_heal" ] && echo "  [SWITCH] $TMP_ROOT/hicar_no_ann_heal PRESENT (auto conn=112 self-heal disabled)"
[ -f "$TMP_ROOT/hicar_no_hfp_yield" ] && echo "  [SWITCH] $TMP_ROOT/hicar_no_hfp_yield PRESENT (all auto BT HFP yield disabled)"
[ -f "$TMP_ROOT/hicar_no_session_hfp_yield" ] && echo "  [SWITCH] $TMP_ROOT/hicar_no_session_hfp_yield PRESENT"
[ -f "$APP_DIR/icon_on_mirrorlink" ] && echo "  [ICON]   icon_on_mirrorlink PRESENT (MirrorLink slot shows HUAWEI HiCar icon)"
[ ! -f "$APP_DIR/icon_on_mirrorlink" ] && echo "  [ICON]   icon_on_mirrorlink ABSENT (MirrorLink slot hidden unless icon pack installed)"
MCF_PATH="$APP_ROOT/eso/hmi/lsd/Resources/skin3/images.mcf"
if [ -f "$MCF_PATH" ]; then
    echo "  [SKIN]   images.mcf size=$(get_size "$MCF_PATH") B (P2878 standard patch target: 3,441 blocks)"
fi
[ -f "$TMP_ROOT/hicar_show_mirrorlink" ] && echo "  [SWITCH] $TMP_ROOT/hicar_show_mirrorlink PRESENT (MirrorLink hide bypassed)"
[ -f "$TMP_ROOT/hicar_veh_ctrl_probe_reply" ] && echo "  [SWITCH] $TMP_ROOT/hicar_veh_ctrl_probe_reply PRESENT (type=500 probe reply enabled)"
[ -f "$TMP_ROOT/hicar_enable_veh_ctrl" ] && echo "  [SWITCH] $TMP_ROOT/hicar_enable_veh_ctrl PRESENT (type=508 -> :6001 climate allowlist enabled)"
echo "  [INFO]   P2878 OEM audio.json blacklist=[325]; check /tmp/hicar_debug.log for HFP/VehCtrl(500/508)"
if command -v usb >/dev/null 2>&1; then
    RTL_USB=$(usb -v 2>/dev/null | awk 'BEGIN{IGNORECASE=1} /0bda/ && /8771/ {c++} END{print c+0}')
    if [ "$RTL_USB" -gt 0 ] 2>/dev/null; then
        echo "  [BT-USB] RTL8761B (0BDA:8771) DETECTED ($RTL_USB hit) -> wireless HiCar hardware ready"
    else
        echo "  [BT-USB] RTL8761B (0BDA:8771) NOT DETECTED -> wired OK; wireless requires ORICO BTA-508 / RTL8761B dongle"
    fi
fi
[ -f "$PERSIST_DIR/video.conf" ] && echo "  [CFG]    video.conf: $(awk 'NR<=4 {printf "%s ", $0} END{print ""}' "$PERSIST_DIR/video.conf" 2>/dev/null)"
[ -f "$PERSIST_DIR/cluster_map.conf" ] && echo "  [CFG]    cluster_map.conf: $(awk 'NR<=4 {printf "%s ", $0} END{print ""}' "$PERSIST_DIR/cluster_map.conf" 2>/dev/null)"
[ -f "$TMP_ROOT/hicar_pf_fail.conf" ] && echo "  [WARN]   $TMP_ROOT/hicar_pf_fail.conf PRESENT (last pfctl candidate saved for diagnostics)"

echo ""
echo "--- 5b. v2.0 Wireless Dual-Mode Status (0BDA:8771 BT Hub / :50441 / bcm0 / PF 7200:7205+6036 / :6036/qr) ---"
if [ -f "$TMP_ROOT/proj_owner.state" ]; then
    echo "  Proj Owner     : $(awk 'NR==1 {print $0}' "$TMP_ROOT/proj_owner.state")"
else
    echo "  Proj Owner     : (idle / no $TMP_ROOT/proj_owner.state)"
fi

if [ -f "$TMP_ROOT/touareg_bt_hub.port" ]; then
    HUB_INFO=$(awk -F= '
    BEGIN { port = "?"; pid = "?"; ts = "?"; mac = "?" }
    {
        k = $1; gsub(/^[ \t]+|[ \t\r]+$/, "", k)
        v = substr($0, index($0, "=") + 1); gsub(/\r$/, "", v)
        if (k == "port") port = v
        else if (k == "pid") pid = v
        else if (k == "ts") ts = v
        else if (k == "bt_mac") mac = v
    }
    END { print "port=" port " pid=" pid " ts=" ts " bt_mac=" mac }
    ' "$TMP_ROOT/touareg_bt_hub.port")
    echo "  Dual BT Hub    : ACTIVE ($TMP_ROOT/touareg_bt_hub.port | $HUB_INFO)"
else
    echo "  Dual BT Hub    : INACTIVE (no $TMP_ROOT/touareg_bt_hub.port; ICCOA shared proxy :50441 offline)"
fi

if [ -f "$TMP_ROOT/hicar_wireless_info.json" ]; then
    WL_INFO=$(awk '
    {
        line = $0; sub(/\r$/, "", line)
        buf = buf " " line
    }
    END {
        ks[1] = "pin"; ks[2] = "bt_mac"; ks[3] = "qr_url"
        ks[4] = "bcm0_ip"; ks[5] = "bcm0_channel"; ks[6] = "state"
        for (ki = 1; ki <= 6; ki++) {
            key = ks[ki]
            val[key] = ""
            pat = "\"" key "\""
            pos = index(buf, pat)
            if (pos == 0) continue
            rest = substr(buf, pos + length(pat))
            sub(/^[ \t]*:[ \t]*/, "", rest)
            if (substr(rest, 1, 1) == "\"") {
                rest = substr(rest, 2)
                out = ""
                for (i = 1; i <= length(rest); i++) {
                    c = substr(rest, i, 1)
                    if (c == "\\" && i < length(rest)) {
                        i++
                        out = out substr(rest, i, 1)
                    } else if (c == "\"") {
                        break
                    } else {
                        out = out c
                    }
                }
                val[key] = out
            } else {
                sub(/[ \t,\r\n}].*$/, "", rest)
                val[key] = rest
            }
        }
        pin = val["pin"]; mac = val["bt_mac"]; qr = val["qr_url"]
        ip = val["bcm0_ip"]; ch = val["bcm0_channel"]; st = val["state"]
        print "state=" (st != "" ? st : "?") " pin=" (pin != "" ? pin : "------") \
              " bt_mac=" (mac != "" ? mac : "?") " bcm0=" (ip != "" ? ip : "10.174.189.1") \
              "(ch=" (ch != "" ? ch : "?") ")"
        if (qr != "") print "  Pairing QR URL : " qr
        print "  Pairing Web UI : http://" (ip != "" ? ip : "10.174.189.1") ":6036/qr (or http://127.0.0.1:6036/qr)"
    }
    ' "$TMP_ROOT/hicar_wireless_info.json")
    echo "  Wireless Info  : PRESENT ($TMP_ROOT/hicar_wireless_info.json)"
    echo "$WL_INFO" | awk 'NR==1 { print "    " $0 } NR>1 { print $0 }'
else
    echo "  Wireless Info  : NOT READY (no $TMP_ROOT/hicar_wireless_info.json)"
fi

AP_CFG_PATH=""
for cand in "$TMP_ROOT/ap.config.bcm0" "$TMP_ROOT/ap.config.bcm1"; do
    if [ -f "$cand" ]; then
        IS_BCM0=$(awk -F= '
        BEGIN { iface = ""; has_ssid = 0; has_psk = 0 }
        {
            k = $1; gsub(/^[ \t]+|[ \t\r]+$/, "", k)
            v = substr($0, index($0, "=") + 1); gsub(/^[ \t]+|[ \t\r]+$/, "", v)
            if (k == "interface") iface = v
            else if (k == "ssid" && length(v) > 0) has_ssid = 1
            else if (k == "wpa_passphrase" && length(v) > 0) has_psk = 1
        }
        END { print (iface == "bcm0" && has_ssid == 1 && has_psk == 1) ? 1 : 0 }
        ' "$cand")
        if [ "$IS_BCM0" = "1" ]; then
            AP_CFG_PATH="$cand"
            break
        fi
    fi
done
if [ -z "$AP_CFG_PATH" ]; then
    for cand in "$TMP_ROOT/ap.config.bcm0" "$TMP_ROOT/ap.config.bcm1"; do
        if [ -f "$cand" ]; then
            AP_CFG_PATH="$cand"
            break
        fi
    done
fi

if [ -n "$AP_CFG_PATH" ]; then
    AP_SUMMARY=$(awk -F= '
    BEGIN { iface = ""; ssid = "?"; ch = "?"; hw = ""; hid = "0"; psk = "MISSING" }
    {
        k = $1; gsub(/^[ \t]+|[ \t\r]+$/, "", k)
        v = substr($0, index($0, "=") + 1); gsub(/\r$/, "", v)
        if (k == "interface") iface = v
        else if (k == "ssid") ssid = v
        else if (k == "channel") ch = v
        else if (k == "hw_mode") hw = v
        else if (k == "ignore_broadcast_ssid") hid = v
        else if (k == "wpa_passphrase" && length(v) > 0) psk = "SET(" length(v) "ch)"
    }
    END {
        band = ""
        if (ch ~ /^[0-9]+$/) {
            c = ch + 0
            if (c >= 1 && c <= 13) band = " (" (2407 + c * 5) "MHz 2.4GHz)"
            else if (c == 14) band = " (2484MHz 2.4GHz)"
            else if (c >= 36) band = " (" (5000 + c * 5) "MHz 5GHz)"
        }
        if_s = (iface != "") ? ("iface=" iface " ") : ""
        warn = (hid == "1") ? " [WARN:HIDDEN_SSID]" : ""
        print if_s "ssid=\"" ssid "\" ch=" ch band " psk=" psk " hidden=" hid warn
    }
    ' "$AP_CFG_PATH")
    echo "  bcm0 AP Config : PRESENT ($AP_CFG_PATH | $AP_SUMMARY)"
else
    echo "  bcm0 AP Config : NOT FOUND ($TMP_ROOT/ap.config.bcm0 or $TMP_ROOT/ap.config.bcm1)"
fi

if command -v ifconfig >/dev/null 2>&1; then
    BCM0_INFO=$(ifconfig bcm0 2>/dev/null | awk '
    BEGIN { flags = ""; ip = ""; addr = ""; st = "" }
    NR == 1 { flags = $0 }
    /inet / { for (i = 1; i <= NF; i++) if ($i == "inet") { ip = $(i + 1); break } }
    /address:/ { addr = $2 }
    /status:/ { st = $2 }
    END {
        if (flags == "") print "NOT_FOUND"
        else print "ip=" (ip != "" ? ip : "none") " status=" (st != "" ? st : "unknown") " mac=" (addr != "" ? addr : "n/a")
    }
    ')
    echo "  bcm0 Interface : $BCM0_INFO"
else
    echo "  bcm0 Interface : 'ifconfig' not in PATH"
fi

if command -v pfctl >/dev/null 2>&1; then
    PF_RES=$(pfctl -sr 2>/dev/null | awk '
    BEGIN { p7200 = 0; u7203 = 0; p6036 = 0; iccoa = 0; oem = 0 }
    /bcm0/ && (/7200:7205/ || /7200/) { p7200++ }
    /bcm0/ && /udp/ && (/7203:7205/ || /7204/) { u7203++ }
    /bcm0/ && /tcp/ && /6036/ { p6036++ }
    /bcm0/ && (/57209/ || /15550/) { iccoa++ }
    /bcm2|50421|ncm0/ { oem++ }
    END {
        print "bcm0:tcp_7200:7205=" (p7200 > 0 ? "PASS" : "MISSING") \
              " bcm0:udp_7203:7205=" (u7203 > 0 ? "PASS" : "MISSING") \
              " bcm0:tcp_6036=" (p6036 > 0 ? "PASS" : "MISSING") \
              " iccoa_wl_rules=" iccoa " oem_rules=" oem
    }
    ')
    echo "  PF Firewall    : $PF_RES"
else
    echo "  PF Firewall    : 'pfctl' not in PATH"
fi
[ -f "$TMP_ROOT/hicar_pf.conf" ] && echo "  PF Stage File  : PRESENT ($TMP_ROOT/hicar_pf.conf | $(get_size "$TMP_ROOT/hicar_pf.conf") B)"
if [ -f "$TMP_ROOT/hicar_pf_err.txt" ] && [ -s "$TMP_ROOT/hicar_pf_err.txt" ]; then
    echo "  [WARN] PF Error ($TMP_ROOT/hicar_pf_err.txt):"
    tail -n 5 "$TMP_ROOT/hicar_pf_err.txt" | awk '{print "    " $0}'
fi

if command -v netstat >/dev/null 2>&1; then
    PORTS_OUT=$(netstat -an 2>/dev/null | awk '
    /([.:]50441|[.:]50432|[.:]6036|[.:]7200|[.:]7201|[.:]7202|[.:]7204)([ \t]|$)/ {
        print "    " $0
        c++
        if (c >= 14) exit
    }
    ')
    if [ -n "$PORTS_OUT" ]; then
        echo "  Sockets (50441/50432/6036/7200..7204):"
        echo "$PORTS_OUT"
    else
        echo "  Sockets (50441/50432/6036/7200..7204): none listening"
    fi
else
    echo "  Sockets (50441/50432/6036/7200..7204): 'netstat' not in PATH"
fi

if [ -f "$TMP_ROOT/hicar_debug.log" ]; then
    WL_EVENTS=$(awk '
    /wpa_passphrase|psk=|password=/ { next }
    /BT_DUAL|0BDA|0bda|8771|50441|FDEE|FE35|FE36|bcm0|7200:7205|BT_HFP_CONNECTED|WIRELESS|HOTSPOT/ {
        buf[n++ % 10] = $0
    }
    END {
        s = (n > 10) ? n - 10 : 0
        for (i = s; i < n; i++) print "    " buf[i % 10]
    }
    ' "$TMP_ROOT/hicar_debug.log" 2>/dev/null)
    if [ -n "$WL_EVENTS" ]; then
        echo "  Recent v2.0 Wireless/BT Hub events (last 10 lines):"
        echo "$WL_EVENTS"
    fi
fi

echo ""
echo "--- 6. VWHicarBridge State ($TMP_ROOT/hicar_touch_probe.state & :6036) ---"
if [ -f "$TMP_ROOT/hicar_touch_probe.state" ]; then
    cat "$TMP_ROOT/hicar_touch_probe.state"
else
    echo "  (not yet written)"
fi
if [ -f "$TMP_ROOT/hicar_touch_probe.log" ]; then
    echo "  Recent [AF6036]/[BTW] events (last 10 lines):"
    awk '/\[AF6036\]|\[BTW\]/ { buf[n++ % 10] = $0 } END { s = (n > 10) ? n - 10 : 0; for (i = s; i < n; i++) print "    " buf[i % 10] }' "$TMP_ROOT/hicar_touch_probe.log" 2>/dev/null
fi

echo ""
echo "--- 7. Recent Daemon Log ($TMP_ROOT/hicar_debug.log, last 35 lines) ---"
if [ -f "$TMP_ROOT/hicar_debug.log" ]; then
    awk '!/wpa_passphrase|psk=|password=/ { buf[n++ % 35] = $0 } END { s = (n > 35) ? n - 35 : 0; for (i = s; i < n; i++) print buf[i % 35] }' "$TMP_ROOT/hicar_debug.log" 2>/dev/null
else
    echo "  (no $TMP_ROOT/hicar_debug.log)"
fi
