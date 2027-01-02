#!/usr/bin/env python3
"""
Build, verify, and package VW Touareg CR7 (MH2p / QNX 6.6)
  Huawei HiCar v2.0.14 = v2.0.12 official base + Style 1 HD Monochrome Icon (v1.1).

Strict rules:
  - Uses v2.0.14 QNX binary compiled from main (build/qnx/touareg_hicard), preserving
    ALL v2.0.12 features (Issue #1/#2/#3/#4, SHM V2 cluster projection, HFP passthrough, etc.).
  - Uses unmodified signed ModKit Data/ + Meta/ and VWHicarBridge.jar from v2.0.12 release ZIP.
  - Replaces ONLY the 11 MirrorLink-exclusive physical MCF IDs with Style 1 HD monochrome
    HUAWEI HiCar (3-line official 'HC', pixel-matched to P2878 OEM CarPlay/ICCOA, zero clipping).
  - ZERO changes to ICCOA CarLink, Baidu CarLife, Apple CarPlay, or Android Auto!
  - QNX 6.6 safe: stages hicar_skin_patcher onto executable storage (/tmp -> /mnt/app/eso/bin/apps -> backup).
  - Syncs deploy/modkit_usb/update_install.sh & update_uninstall.sh from the single source of truth.
"""

import argparse
import hashlib
import io
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile
import zlib

from PIL import Image

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SKIN_V1_DIR = os.path.join(ROOT, "skin_pack")
SKIN_HD_DIR = os.path.join(ROOT, "skin_pack_hd_v11")
DEPLOY_DIR = os.path.join(ROOT, "deploy")
DIST_DIR = os.path.join(ROOT, "dist")

VERSION = "2.0.14"
ICON_VER = "1.1"

QNX_BIN = os.path.join(ROOT, "build", "qnx", "touareg_hicard")
QNX_PATCHER = os.path.join(SKIN_V1_DIR, "hicar_skin_patcher")
HICAR_HMCF = os.path.join(SKIN_HD_DIR, "hicar_mcf_blocks.bin")
OEM_ML_HMCF = os.path.join(SKIN_V1_DIR, "oem_ml_blocks.bin")
HRES_BIN = os.path.join(SKIN_V1_DIR, "hicar_res_patches.bin")

OUT_INSTALL_ZIP = os.path.join(DIST_DIR, f"touareg_hicar_usb_v{VERSION}.zip")
OUT_UNINSTALL_ZIP = os.path.join(DIST_DIR, f"touareg_hicar_uninstall_usb_v{VERSION}.zip")
OUT_ICON_TAR = os.path.join(DIST_DIR, f"touareg_hicar_hd_icon_v{ICON_VER}.tar")
OUT_SHA_TXT = os.path.join(DIST_DIR, f"SHA256SUMS_v{VERSION}.txt")

MCF_MAGIC = b"\x89MCF\r\n\x1a\n"

HICAR_MCF_SPECS = {
    2269: (240, 64,  0x1104, 3481, "home_card_240x64"),
    2273: (240, 64,  0x1104, 2350, "appconn_240x64"),
    2397: (206, 92,  0x1104, 2362, "narrow_4proto_206x92"),
    2401: (206, 92,  0x1104, 2358, "btn_active_206x92"),
    2402: (206, 92,  0x1104, 2357, "btn_inactive_206x92"),
    2652: (192, 198, 0x1104, 3406, "mainmenu_192x198"),
    1492: (72,  72,  0x1104, 3407, "sidebar_72x72"),
    2934: (302, 302, 0x1104, 2971, "audiolg_norm_302x302"),
    2933: (302, 302, 0x1104, 2972, "audiolg_act_302x302"),
    2675: (182, 214, 0x1104, 3075, "audiosm_norm_182x214"),
    2674: (182, 214, 0x1104, 3076, "audiosm_act_182x214"),
}

FORBIDDEN_IDS = {
    2348, 2932, 2673, 2941, 2681,
    2271, 2275, 2399, 2404, 2405, 2656, 1499, 2943, 2942, 2683, 2682,
    2270, 2274, 2398, 2403, 2654, 1496, 2940, 2939, 2938, 2680, 2679, 2678, 1221, 1220,
    2272, 2276, 2400, 2406, 2658, 1501, 2946, 2945, 2944, 2688, 2687, 2686,
}

FORBIDDEN_PRIVACY_PATTERNS = [
    (re.compile(rb"(?i)C:\\Users\\|/Users/Administrator|C:/Users/|Administrator"), "Local Windows/user path"),
    (re.compile(rb"(?i)\\.gemini\\|/\.gemini/|antigravity"), "Local agent workspace path"),
    (re.compile(rb"(?i)BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY"), "Private key material"),
    (re.compile(rb"(?i)gh[pousr]_[A-Za-z0-9]{20,}"), "GitHub token"),
]

FORBIDDEN_SH_PATTERNS = [
    (re.compile(r"\bsed\s+-i\b"), "sed -i forbidden on QNX 6.6"),
    (re.compile(r"\bmktemp\b"), "mktemp forbidden on QNX 6.6"),
    (re.compile(r"\bdirname\b"), "dirname forbidden on QNX 6.6"),
    (re.compile(r"(?:^|[|;&(\s])tr\s"), "tr forbidden on QNX 6.6"),
    (re.compile(r"(?:^|[|;&(\s])wc\s"), "wc forbidden on QNX 6.6"),
    (re.compile(r"\bcurl\b"), "curl forbidden on QNX 6.6"),
    (re.compile(r"(?:^|[\s;|&])\[\["), "bashism '[[' forbidden"),
    (re.compile(r"(?:^|[;\s])local\s+[A-Za-z_]"), "bashism 'local' forbidden"),
]


def _crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fp:
        for chunk in iter(lambda: fp.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_mcf_toc(data: bytes):
    assert data[:8] == MCF_MAGIC
    num = struct.unpack_from("<I", data, 0x30)[0]
    entries = [struct.unpack_from("<4sIII", data, 0x34 + i * 16) for i in range(num)]
    return num, entries


def audit_all_11_hmcf_icons(hmcf_path: str) -> None:
    print("\n=== ALL 11 HMCF ICONS PIXEL & CLIPPING AUDIT ===")
    blob = open(hmcf_path, "rb").read()
    magic, ver, cnt, pcrc = struct.unpack_from("<4sIII", blob, 0)
    assert magic == b"HMCF" and ver == 1 and cnt == 11 and _crc32(blob[16:]) == pcrc
    pos = 16
    seen = set()
    for _ in range(cnt):
        eid, bsz = struct.unpack_from("<II", blob, pos)
        pos += 8
        blk = blob[pos : pos + bsz]
        pos += bsz
        seen.add(eid)
        hcrc = struct.unpack_from("<I", blk, 0x18)[0]
        bcrc = struct.unpack_from("<I", blk, len(blk) - 4)[0]
        assert _crc32(blk[:0x18]) == hcrc, f"Header CRC mismatch on id={eid}"
        assert _crc32(blk[0x1C:-4]) == bcrc, f"Body CRC mismatch on id={eid}"
        w, h, _fmt, _flg = struct.unpack_from("<HHHH", blk, 0x1C)
        im = Image.frombytes("RGBA", (w, h), zlib.decompress(blk[0x24:-4]))
        a_bytes = im.split()[3].tobytes()
        min_x, max_x, min_y, max_y, max_a, edge_a = w, -1, h, -1, 0, 0
        for y in range(h):
            row = a_bytes[y * w : (y + 1) * w]
            for x, av in enumerate(row):
                if av > max_a:
                    max_a = av
                if av > 8:
                    if x < min_x: min_x = x
                    if x > max_x: max_x = x
                    if y < min_y: min_y = y
                    if y > max_y: max_y = y
                if x == 0 or x == w - 1 or y == 0 or y == h - 1:
                    if av > edge_a:
                        edge_a = av
        if eid in (1492, 2269, 2273, 2397, 2401, 2402):
            lm, rm = min_x, w - 1 - max_x
            tm, bm = min_y, h - 1 - max_y
            print(f"  id={eid:4d} {w:3d}x{h:3d} max_a={max_a:3d} bbox=({min_x},{min_y})..({max_x},{max_y}) margin=(L{lm},R{rm},T{tm},B{bm}) edge_a={edge_a}")
            assert edge_a == 0, f"CLIPPING DETECTED on id={eid}: edge_a={edge_a}!"
            assert lm >= 4 and rm >= 4, f"Tight horizontal margin on id={eid}: L={lm}, R={rm}!"
            exp_a = 255 if eid in (1492, 2269, 2401) else 115
            assert abs(max_a - exp_a) <= 1, f"Alpha mismatch on id={eid}: got={max_a}, exp={exp_a}"
        else:
            print(f"  id={eid:4d} {w:3d}x{h:3d} max_a={max_a:3d} bbox=({min_x},{min_y})..({max_x},{max_y}) (full plate)")
    assert seen == set(HICAR_MCF_SPECS.keys()) and pos == len(blob)
    print("  [PASS] All 11 HMCF icons passed CRC32, alpha, margin & zero-clipping checks!")


INSTALL_ICON_SH = r"""#!/bin/sh
# Touareg CR7 (MH2p / QNX 6.6) HUAWEI HiCar HD Monochrome Icon Installer v1.1 (Style 1)
# Replaces ONLY the 11 MirrorLink-exclusive physical MCF IDs + optional MirrorLink i18n strings.
# ZERO modifications to ICCOA CarLink, Baidu CarLife, Apple CarPlay, or Android Auto!
# QNX 6.6 safe: stages hicar_skin_patcher on executable storage (/tmp -> /mnt/app/eso/bin/apps -> backup).

export PATH=/sbin:/usr/sbin:/bin:/usr/bin:/mnt/app/armle/sbin:/mnt/app/armle/usr/sbin:/mnt/app/armle/bin:/mnt/app/armle/usr/bin:$PATH
if [ -n "${HICAR_EXTRA_PATH:-}" ]; then
    export PATH="$HICAR_EXTRA_PATH:$PATH"
fi

case "$0" in
    */*) SRC_DIR="${0%/*}" ;;
    *)   SRC_DIR="." ;;
esac
SRC=$(cd "$SRC_DIR" && pwd)

APP_ROOT="${HICAR_APP_ROOT:-/mnt/app}"
SKIN_DIR="${HICAR_SKIN_DIR:-$APP_ROOT/eso/hmi/lsd/Resources/skin3}"
I18N_DIR="$SKIN_DIR/i18n"
HICAR_APP_DIR="${HICAR_APP_DIR:-$APP_ROOT/eso/bin/apps/touareg_hicar}"
ICON_FLAG="$HICAR_APP_DIR/icon_on_mirrorlink"
TMP_ROOT="${HICAR_TMP_ROOT:-/tmp}"
SKIP_MOUNT="${HICAR_SKIP_MOUNT:-0}"

BACKUP_DIR="${HICAR_BACKUP_DIR:-/mnt/persist_new/backup}"
HICAR_BAK_DIR="$BACKUP_DIR/hicar_icon"
STAGE_DIR="$HICAR_BAK_DIR/.stage_v11"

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
            echo "ABORT: unknown option: $arg"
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

RUN_PATCHER=""
RUN_PATCHER_TMP=""
APP_TMP_RW=0
cleanup_all() {
    rm -rf "$STAGE_DIR" 2>/dev/null
    if [ -n "$RUN_PATCHER_TMP" ] && [ -f "$RUN_PATCHER_TMP" ]; then
        rm -f "$RUN_PATCHER_TMP" 2>/dev/null
    fi
    if [ "$APP_TMP_RW" = "1" ] && [ "$SKIP_MOUNT" != "1" ]; then
        sync
        mount -ur "$APP_ROOT" 2>/dev/null
        APP_TMP_RW=0
    fi
}
trap 'cleanup_all' EXIT INT TERM HUP

echo "================================================================"
echo " Touareg CR7 HUAWEI HiCar HD Monochrome Icon Installer v1.1"
echo " Style : Style 1 (3-Line Official HC, VW OEM Matched)"
echo " Scope : MirrorLink slot ONLY (ICCOA/CarLife/CarPlay UNTOUCHED)"
echo "================================================================"

PATCHER="$SRC/hicar_skin_patcher"
HICAR_BLK="$SRC/hicar_mcf_blocks.bin"
OEM_ML_BLK="$SRC/oem_ml_blocks.bin"
RES_PATCH="$SRC/hicar_res_patches.bin"

if [ -f "$SRC/FILE_SIZES" ]; then
    CNT=0
    while read -r exp_sz rel_path; do
        [ -z "$exp_sz" ] && continue
        case "$exp_sz" in \#*) continue ;; esac
        chk_f="$SRC/$rel_path"
        if [ ! -f "$chk_f" ]; then
            echo "ABORT: missing manifest file $chk_f"
            exit 1
        fi
        act_sz=$(get_size "$chk_f")
        if [ "$act_sz" != "$exp_sz" ]; then
            echo "ABORT: FILE_SIZES mismatch on $rel_path ($act_sz != $exp_sz)"
            exit 1
        fi
        CNT=$((CNT + 1))
    done < "$SRC/FILE_SIZES"
    echo "[MANIFEST OK] FILE_SIZES verified ($CNT files)"
fi

for req in "$PATCHER" "$HICAR_BLK" "$OEM_ML_BLK" "$RES_PATCH"; do
    if [ ! -f "$req" ] || [ ! -s "$req" ]; then
        echo "ABORT: missing $req"
        exit 1
    fi
done

if [ ! -f "$SKIN_DIR/images.mcf" ] || [ ! -s "$SKIN_DIR/images.mcf" ]; then
    echo "ABORT: live images.mcf missing: $SKIN_DIR/images.mcf"
    exit 1
fi

if [ "$SKIP_MOUNT" != "1" ]; then
    APP_FREE_KB=$(get_free_kb "$APP_ROOT")
    if [ -n "$APP_FREE_KB" ] && [ "$APP_FREE_KB" -lt "$MIN_APP_FREE_KB" ] 2>/dev/null; then
        echo "ABORT: low space on $APP_ROOT (${APP_FREE_KB} KB < ${MIN_APP_FREE_KB} KB)"
        exit 1
    fi
    PERSIST_FREE_KB=$(get_free_kb "$BACKUP_DIR")
    if [ -z "$PERSIST_FREE_KB" ]; then
        PERSIST_FREE_KB=$(get_free_kb /mnt/persist_new)
    fi
    if [ -n "$PERSIST_FREE_KB" ] && [ "$PERSIST_FREE_KB" -lt "$MIN_PERSIST_FREE_KB" ] 2>/dev/null; then
        echo "ABORT: low space on persist (${PERSIST_FREE_KB} KB < ${MIN_PERSIST_FREE_KB} KB)"
        exit 1
    fi
fi

mkdir -p "$BACKUP_DIR" "$HICAR_BAK_DIR" 2>/dev/null || {
    [ "$SKIP_MOUNT" != "1" ] && mount -uw /mnt/persist_new 2>/dev/null
    mkdir -p "$BACKUP_DIR" "$HICAR_BAK_DIR" || { echo "ABORT: cannot create $HICAR_BAK_DIR"; exit 1; }
}

if [ -n "${HICAR_SKIN_PATCHER_BIN:-}" ] && [ -x "$HICAR_SKIN_PATCHER_BIN" ]; then
    RUN_PATCHER="$HICAR_SKIN_PATCHER_BIN"
else
    for _cand_dir in "$TMP_ROOT" "$APP_ROOT/eso/bin/apps" "$HICAR_BAK_DIR"; do
        [ -d "$_cand_dir" ] || continue
        if [ "$_cand_dir" = "$APP_ROOT/eso/bin/apps" ] && [ "$SKIP_MOUNT" != "1" ]; then
            if mount -uw "$APP_ROOT" 2>/dev/null; then
                APP_TMP_RW=1
            fi
        fi
        _cand="$_cand_dir/hicar_skin_patcher"
        if cp -f "$PATCHER" "$_cand" 2>/dev/null && chmod 755 "$_cand" 2>/dev/null; then
            if "$_cand" --version >/dev/null 2>&1; then
                RUN_PATCHER="$_cand"
                if [ "$_cand_dir" != "$HICAR_BAK_DIR" ]; then
                    RUN_PATCHER_TMP="$_cand"
                fi
                break
            fi
            rm -f "$_cand" 2>/dev/null
        fi
    done
fi

if [ -z "$RUN_PATCHER" ]; then
    echo "ABORT: hicar_skin_patcher could not execute on any candidate directory"
    exit 1
fi
echo "[TOOL OK] $("$RUN_PATCHER" --version) (via $RUN_PATCHER)"

echo "[VERIFY] Auditing live $SKIN_DIR/images.mcf ..."
if ! "$RUN_PATCHER" verify-mcf "$SKIN_DIR/images.mcf"; then
    echo "ABORT: live images.mcf is not standard P2878 3,441-block MCF or failed 5x CRC32 audit."
    echo "       Safely skipping icon patch (HiCar v2.0.14 core remains intact and usable)."
    exit 1
fi

backup_orig_once() {
    bname="$1"
    cur_f="$2"
    orig_f="$BACKUP_DIR/$bname.orig"
    [ -f "$orig_f" ] && [ -s "$orig_f" ] && return 0
    [ -f "$cur_f" ] || return 0
    if cp -f "$cur_f" "$orig_f.new" 2>/dev/null; then
        chmod 644 "$orig_f.new" 2>/dev/null
        mv -f "$orig_f.new" "$orig_f" 2>/dev/null
        echo "[BACKUP] Saved first-time backup -> $orig_f"
    fi
}
backup_orig_once "images.mcf" "$SKIN_DIR/images.mcf"
for rname in zh_CN.res en_US.res default.res zh_HK.res zh_TW.res; do
    [ -f "$I18N_DIR/$rname" ] && backup_orig_once "$rname" "$I18N_DIR/$rname"
done

if [ ! -f "$HICAR_BAK_DIR/oem_ml_blocks.bin" ] || [ ! -s "$HICAR_BAK_DIR/oem_ml_blocks.bin" ]; then
    cp -f "$OEM_ML_BLK" "$HICAR_BAK_DIR/oem_ml_blocks.bin.new" \
        && chmod 644 "$HICAR_BAK_DIR/oem_ml_blocks.bin.new" 2>/dev/null \
        && mv -f "$HICAR_BAK_DIR/oem_ml_blocks.bin.new" "$HICAR_BAK_DIR/oem_ml_blocks.bin" \
        || { rm -f "$HICAR_BAK_DIR/oem_ml_blocks.bin.new" 2>/dev/null; echo "ABORT: failed backing up oem_ml_blocks.bin"; exit 1; }
fi
cp -f "$PATCHER" "$HICAR_BAK_DIR/hicar_skin_patcher" 2>/dev/null
cp -f "$RES_PATCH" "$HICAR_BAK_DIR/hicar_res_patches.bin" 2>/dev/null
[ -f "$SRC/uninstall_hicar_icon.sh" ] && cp -f "$SRC/uninstall_hicar_icon.sh" "$HICAR_BAK_DIR/uninstall_hicar_icon.sh" 2>/dev/null && chmod 755 "$HICAR_BAK_DIR/uninstall_hicar_icon.sh" 2>/dev/null

rm -rf "$STAGE_DIR" 2>/dev/null
mkdir -p "$STAGE_DIR" || { echo "ABORT: cannot create $STAGE_DIR"; exit 1; }

echo "[STAGE] Patching 11 MirrorLink blocks -> Style 1 HD HUAWEI HiCar (all other blocks untouched)..."
if ! "$RUN_PATCHER" apply-mcf "$SKIN_DIR/images.mcf" "$HICAR_BLK" "$STAGE_DIR/images.mcf.new"; then
    echo "ABORT: apply-mcf failed (live images.mcf untouched)"
    exit 1
fi
if ! "$RUN_PATCHER" verify-mcf "$STAGE_DIR/images.mcf.new"; then
    echo "ABORT: staged images.mcf failed post-patch CRC32 verify"
    exit 1
fi

STAGED_LANGS=""
if [ "$ICONS_ONLY" != "1" ]; then
    for rname in zh_CN.res en_US.res default.res zh_HK.res zh_TW.res; do
        if [ -f "$I18N_DIR/$rname" ] && [ -s "$I18N_DIR/$rname" ]; then
            if "$RUN_PATCHER" apply-res "$I18N_DIR/$rname" "$RES_PATCH" "$rname" "$STAGE_DIR/$rname.new"; then
                STAGED_LANGS="$STAGED_LANGS $rname"
            else
                echo "[WARN] i18n $rname did not match P2878 offset table -> leaving $rname untouched (icons still applied)"
                rm -f "$STAGE_DIR/$rname.new" 2>/dev/null
            fi
        fi
    done
fi
sync 2>/dev/null

[ "$SKIP_MOUNT" != "1" ] && { mount -uw "$APP_ROOT" || { echo "ABORT: mount -uw $APP_ROOT failed"; exit 1; }; }

install_atomic() {
    src_f="$1"
    dst_f="$2"
    want_s=$(get_size "$src_f")
    if ! cp -f "$src_f" "$dst_f.new"; then
        rm -f "$dst_f.new" 2>/dev/null
        [ "$SKIP_MOUNT" != "1" ] && { sync; mount -ur "$APP_ROOT" 2>/dev/null; }
        echo "ABORT: copy failed for $dst_f"
        exit 1
    fi
    chmod 644 "$dst_f.new" 2>/dev/null
    if ! mv -f "$dst_f.new" "$dst_f"; then
        rm -f "$dst_f.new" 2>/dev/null
        [ "$SKIP_MOUNT" != "1" ] && { sync; mount -ur "$APP_ROOT" 2>/dev/null; }
        echo "ABORT: mv failed for $dst_f"
        exit 1
    fi
    got_s=$(get_size "$dst_f")
    if [ "$got_s" != "$want_s" ]; then
        [ "$SKIP_MOUNT" != "1" ] && { sync; mount -ur "$APP_ROOT" 2>/dev/null; }
        echo "ABORT: size mismatch after install on $dst_f ($got_s != $want_s)"
        exit 1
    fi
    echo "[INSTALLED] $dst_f ($got_s B)"
}

install_atomic "$STAGE_DIR/images.mcf.new" "$SKIN_DIR/images.mcf"
for rname in $STAGED_LANGS; do
    install_atomic "$STAGE_DIR/$rname.new" "$I18N_DIR/$rname"
done

mkdir -p "$HICAR_APP_DIR" 2>/dev/null || {
    [ "$SKIP_MOUNT" != "1" ] && { sync; mount -ur "$APP_ROOT" 2>/dev/null; }
    echo "ABORT: cannot create $HICAR_APP_DIR"
    exit 1
}
if ! echo "hicar_hd_icon_v1.1=style1" > "$ICON_FLAG" 2>/dev/null || [ ! -s "$ICON_FLAG" ]; then
    [ "$SKIP_MOUNT" != "1" ] && { sync; mount -ur "$APP_ROOT" 2>/dev/null; }
    echo "ABORT: failed writing $ICON_FLAG"
    exit 1
fi
chmod 644 "$ICON_FLAG" 2>/dev/null
echo "[FLAG OK] $ICON_FLAG (MirrorLinkHider will display HUAWEI HiCar slot)"

[ "$SKIP_MOUNT" != "1" ] && { sync; mount -ur "$APP_ROOT" 2>/dev/null; }

echo "================================================================"
echo " HICAR_HD_ICON_V11_OK: Style 1 HD HUAWEI HiCar installed!"
echo " - MirrorLink slot  -> HUAWEI HiCar (11 blocks + i18n:${STAGED_LANGS:- none})"
echo " - ICCOA / CarLife  -> 100% UNTOUCHED"
echo " - Apple CarPlay    -> 100% UNTOUCHED"
echo " - Android Auto     -> 100% UNTOUCHED"
echo "================================================================"

if [ "$NO_REBOOT" = "0" ]; then
    echo "Rebooting head unit in 3 seconds..."
    sleep 3
    echo gem-reset > /dev/ooc/system
fi
exit 0
"""

UNINSTALL_ICON_SH = r"""#!/bin/sh
# Touareg CR7 (MH2p / QNX 6.6) HUAWEI HiCar HD Monochrome Icon Uninstaller v1.1
# Restores ONLY the 11 MirrorLink icon blocks & MirrorLink text back to OEM.
# ICCOA CarLink / Baidu CarLife / Apple CarPlay / Android Auto are 100% PRESERVED!

export PATH=/sbin:/usr/sbin:/bin:/usr/bin:/mnt/app/armle/sbin:/mnt/app/armle/usr/sbin:/mnt/app/armle/bin:/mnt/app/armle/usr/bin:$PATH
if [ -n "${HICAR_EXTRA_PATH:-}" ]; then
    export PATH="$HICAR_EXTRA_PATH:$PATH"
fi

case "$0" in
    */*) SRC_DIR="${0%/*}" ;;
    *)   SRC_DIR="." ;;
esac
SRC=$(cd "$SRC_DIR" && pwd)

APP_ROOT="${HICAR_APP_ROOT:-/mnt/app}"
SKIN_DIR="${HICAR_SKIN_DIR:-$APP_ROOT/eso/hmi/lsd/Resources/skin3}"
I18N_DIR="$SKIN_DIR/i18n"
HICAR_APP_DIR="${HICAR_APP_DIR:-$APP_ROOT/eso/bin/apps/touareg_hicar}"
ICON_FLAG="$HICAR_APP_DIR/icon_on_mirrorlink"
TMP_ROOT="${HICAR_TMP_ROOT:-/tmp}"
SKIP_MOUNT="${HICAR_SKIP_MOUNT:-0}"

BACKUP_DIR="${HICAR_BACKUP_DIR:-/mnt/persist_new/backup}"
HICAR_BAK_DIR="$BACKUP_DIR/hicar_icon"
STAGE_DIR="$HICAR_BAK_DIR/.stage_un_v11"

NO_REBOOT=0
for arg in "$@"; do
    case "$arg" in
        --no-reboot) NO_REBOOT=1 ;;
        -h|--help) echo "Usage: sh uninstall_hicar_icon.sh [--no-reboot]"; exit 0 ;;
        *) echo "ABORT: unknown option: $arg"; exit 1 ;;
    esac
done

get_size() {
    ls -l "$1" 2>/dev/null | awk 'NR==1 {print $5+0}'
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

RUN_PATCHER_TMP=""
APP_TMP_RW=0
cleanup_all() {
    rm -rf "$STAGE_DIR" 2>/dev/null
    if [ -n "$RUN_PATCHER_TMP" ] && [ -f "$RUN_PATCHER_TMP" ]; then
        rm -f "$RUN_PATCHER_TMP" 2>/dev/null
    fi
    if [ "$APP_TMP_RW" = "1" ] && [ "$SKIP_MOUNT" != "1" ]; then
        sync
        mount -ur "$APP_ROOT" 2>/dev/null
        APP_TMP_RW=0
    fi
}
trap 'cleanup_all' EXIT INT TERM HUP

echo "================================================================"
echo " Touareg CR7 HUAWEI HiCar HD Icon Uninstaller v1.1"
echo " Scope: Restore MirrorLink ONLY (ICCOA/CarLife/CarPlay KEPT)"
echo "================================================================"

PATCHER=$(find_tool_file "hicar_skin_patcher")
OEM_ML_BLK=$(find_tool_file "oem_ml_blocks.bin")
RES_PATCH=$(find_tool_file "hicar_res_patches.bin")

if [ -z "$PATCHER" ] || [ ! -f "$PATCHER" ]; then
    echo "ABORT: missing hicar_skin_patcher"
    exit 1
fi
if [ ! -f "$SKIN_DIR/images.mcf" ] || [ ! -s "$SKIN_DIR/images.mcf" ]; then
    echo "ABORT: live images.mcf missing"
    exit 1
fi

mkdir -p "$STAGE_DIR" 2>/dev/null || {
    [ "$SKIP_MOUNT" != "1" ] && mount -uw /mnt/persist_new 2>/dev/null
    mkdir -p "$STAGE_DIR" || { echo "ABORT: cannot create $STAGE_DIR"; exit 1; }
}

RUN_PATCHER=""
if [ -n "${HICAR_SKIN_PATCHER_BIN:-}" ] && [ -x "$HICAR_SKIN_PATCHER_BIN" ]; then
    RUN_PATCHER="$HICAR_SKIN_PATCHER_BIN"
else
    for _cand_dir in "$TMP_ROOT" "$APP_ROOT/eso/bin/apps" "$STAGE_DIR"; do
        [ -d "$_cand_dir" ] || continue
        if [ "$_cand_dir" = "$APP_ROOT/eso/bin/apps" ] && [ "$SKIP_MOUNT" != "1" ]; then
            if mount -uw "$APP_ROOT" 2>/dev/null; then
                APP_TMP_RW=1
            fi
        fi
        _cand="$_cand_dir/hicar_skin_patcher"
        if cp -f "$PATCHER" "$_cand" 2>/dev/null && chmod 755 "$_cand" 2>/dev/null; then
            if "$_cand" --version >/dev/null 2>&1; then
                RUN_PATCHER="$_cand"
                if [ "$_cand_dir" != "$STAGE_DIR" ]; then
                    RUN_PATCHER_TMP="$_cand"
                fi
                break
            fi
            rm -f "$_cand" 2>/dev/null
        fi
    done
fi
[ -n "$RUN_PATCHER" ] || { echo "ABORT: hicar_skin_patcher failed to execute"; exit 1; }

if [ -z "$OEM_ML_BLK" ] || [ ! -f "$OEM_ML_BLK" ]; then
    if [ -f "$BACKUP_DIR/images.mcf.orig" ] && [ -s "$BACKUP_DIR/images.mcf.orig" ]; then
        OEM_ML_BLK="$STAGE_DIR/oem_ml_extracted.bin"
        "$RUN_PATCHER" extract-mcf "$BACKUP_DIR/images.mcf.orig" "$OEM_ML_BLK" || { echo "ABORT: extract-mcf failed"; exit 1; }
    else
        echo "ABORT: missing oem_ml_blocks.bin and images.mcf.orig"
        exit 1
    fi
fi

if ! "$RUN_PATCHER" apply-mcf "$SKIN_DIR/images.mcf" "$OEM_ML_BLK" "$STAGE_DIR/images.mcf.new"; then
    echo "ABORT: incremental MirrorLink restore failed"
    exit 1
fi

STAGED_LANGS=""
if [ -n "$RES_PATCH" ] && [ -f "$RES_PATCH" ]; then
    for rname in zh_CN.res en_US.res default.res zh_HK.res zh_TW.res; do
        if [ -f "$I18N_DIR/$rname" ] && [ -s "$I18N_DIR/$rname" ]; then
            if "$RUN_PATCHER" restore-res "$I18N_DIR/$rname" "$RES_PATCH" "$rname" "$STAGE_DIR/$rname.new"; then
                STAGED_LANGS="$STAGED_LANGS $rname"
            else
                echo "[WARN] i18n restore skipped on $rname (offset mismatch)"
                rm -f "$STAGE_DIR/$rname.new" 2>/dev/null
            fi
        fi
    done
fi
sync 2>/dev/null

[ "$SKIP_MOUNT" != "1" ] && { mount -uw "$APP_ROOT" || { echo "ABORT: mount -uw $APP_ROOT failed"; exit 1; }; }

restore_atomic() {
    src_f="$1"
    dst_f="$2"
    want_s=$(get_size "$src_f")
    cp -f "$src_f" "$dst_f.new" && chmod 644 "$dst_f.new" 2>/dev/null && mv -f "$dst_f.new" "$dst_f" || {
        rm -f "$dst_f.new" 2>/dev/null
        [ "$SKIP_MOUNT" != "1" ] && { sync; mount -ur "$APP_ROOT" 2>/dev/null; }
        echo "ABORT: atomic restore failed on $dst_f"
        exit 1
    }
    got_s=$(get_size "$dst_f")
    if [ "$got_s" != "$want_s" ]; then
        [ "$SKIP_MOUNT" != "1" ] && { sync; mount -ur "$APP_ROOT" 2>/dev/null; }
        echo "ABORT: size mismatch restoring $dst_f"
        exit 1
    fi
    echo "[RESTORED] $dst_f ($got_s B)"
}

restore_atomic "$STAGE_DIR/images.mcf.new" "$SKIN_DIR/images.mcf"
for rname in $STAGED_LANGS; do
    restore_atomic "$STAGE_DIR/$rname.new" "$I18N_DIR/$rname"
done
[ -f "$ICON_FLAG" ] && rm -f "$ICON_FLAG" 2>/dev/null && echo "[FLAG REMOVED] $ICON_FLAG"

[ "$SKIP_MOUNT" != "1" ] && { sync; mount -ur "$APP_ROOT" 2>/dev/null; }
# Clean up obsolete hicar_icon toolkit copy after successful restore (NEVER touches $BACKUP_DIR/*.orig!)
[ -d "$HICAR_BAK_DIR" ] && rm -rf "$HICAR_BAK_DIR" 2>/dev/null && echo "[CLEAN] Removed $HICAR_BAK_DIR (pristine *.orig kept)"

echo "HICAR_HD_ICON_V11_UNINSTALL_OK (ICCOA/CarLife/CarPlay 100% preserved)"
if [ "$NO_REBOOT" = "0" ]; then
    sleep 3
    echo gem-reset > /dev/ooc/system
fi
exit 0
"""

UPDATE_INSTALL_SH = r"""#!/bin/ksh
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
"""

UPDATE_UNINSTALL_SH = r"""#!/bin/ksh
# Touareg CR7 (MH2p / QNX 6.6) Huawei HiCar v2.0.14 - ModKit USB Uninstaller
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
echo " Touareg Huawei HiCar v2.0.14 - ModKit USB Uninstaller"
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

echo "[USB UNINSTALL OK] VW_HiCar v2.0.14 removed (icon=$ICON_RESTORE; ICCOA/CarLife/CarPlay 100% preserved)"
exit 0
"""

INSTALL_README_TXT = """========================================================================
 大众途锐 CR7（MH2p）华为 HiCar v2.0.14 正式版 单 U 盘直刷包
 （基于 v2.0.12 + 风格 1 原厂风纯白镂空 HUAWEI HiCar 高清图标 v1.1）
========================================================================

【本版亮点】
- 完整保留 v2.0.12 正式版全部功能（有线 + 无线 BTA-508、code=17 自愈、全屏归一、小艺麦克风、微信通话、HFP 透传、SHM V2 仪表投屏）
- 首次正式合入「风格 1」原厂风纯白镂空 HUAWEI HiCar 高清图标（11 槽位零裁切，对齐原厂 CarPlay / ICCOA）
- 只替换 MirrorLink 闲置槽位为 HUAWEI HiCar，100% 不动 ICCOA / CarLife / Apple CarPlay / Android Auto！
- 修复原版脚本在 QNX /mnt/persist_new noexec 分区下可能无法执行换标器的问题

【适用说明】
- 高清图标补丁针对 P2878 skin3 标准 3,441 块 images.mcf 做了严格 5 重 CRC32 校验；
  若遇其他固件版本或脏 CRC 皮肤文件，安装脚本会自动安全跳过换标并保留 HiCar v2.0.14 核心正常运行。

【刷机步骤（1-3 分钟，全程勿熄火）】
1. 准备容量 <= 32 GB、格式化为 FAT32 的普通 U 盘（勿用 exFAT / NTFS）。
2. 将本压缩包内全部内容直接解压到 U 盘第一层根目录，确认直接看到：
     Data/  Meta/  Mods/  Logs/
   （不要多套文件夹；Mac 用户请删除根目录 ._* 和 .DS_Store。）
3. 发动车辆 → 插入前排数据 USB 口（勿接转接头）。
4. 等约 10 秒车机自动进入更新界面；提示「软件更新完成 / 请移除更新媒体」后，拔出 U 盘等待重启即可！

【重要提醒】
- 之前已刷过 v2.0.x 的车友无需先卸载，直接覆盖重刷即可升级到 v2.0.14 并补出高清图标！
- 刷完请拔出刷机 U 盘，切勿长期插在车上。
- 无线 HiCar 请配奥睿科 BTA-508 (RTL8761B, 0BDA:8771) USB 蓝牙棒；有线直接插数据线即可使用。
"""

UNINSTALL_README_TXT = """========================================================================
 大众途锐 CR7（MH2p）华为 HiCar v2.0.14 正式版 一键无损卸载包
========================================================================

【使用方法】
1. 将本压缩包全部内容解压到 FAT32 格式 U 盘第一层根目录（直接看到 Data/ Meta/ Mods/ Logs/）。
2. 发动车辆，插入前排数据 USB 口，等待提示「软件更新完成 / 请移除更新媒体」后拔盘重启。

【安全说明】
- 完整卸载 HiCar 程序并将 MirrorLink 槽位原位还原为原厂；
- 100% 保留 ICCOA CarLink、Baidu CarLife、Apple CarPlay 和 Android Auto！
- 默认保留 /mnt/persist_new/vw_hicar 配对密钥（如需清除，在 Mods/VW_HiCar/ 下新建空文件 purge_keys.txt 再刷）。
"""


def find_git_bash() -> str:
    for cand in (
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files (x86)\Git\bin\bash.exe",
        "/bin/bash",
        "/bin/sh",
    ):
        if os.path.isfile(cand):
            return cand
    raise RuntimeError("Git Bash not found")


def to_msys(p: str) -> str:
    p = os.path.abspath(p).replace("\\", "/")
    if len(p) >= 2 and p[1] == ":":
        return "/" + p[0].lower() + p[2:]
    return p


def lint_and_syntax_check(bash_bin: str, scripts: dict) -> None:
    with tempfile.TemporaryDirectory(prefix="hc13_sh_") as td:
        for name, blob in scripts.items():
            assert b"\r" not in blob, f"CR found in {name}"
            txt = blob.decode("utf-8")
            for lineno, line in enumerate(txt.splitlines(), 1):
                st = line.strip()
                if not st or st.startswith("#"):
                    continue
                for rx, msg in FORBIDDEN_SH_PATTERNS:
                    if rx.search(line):
                        raise RuntimeError(f"QNX lint {name}:{lineno}: {msg} -> {st}")
            p = os.path.join(td, name.replace("/", "_"))
            open(p, "wb").write(blob)
            r = subprocess.run([bash_bin, "-n", p], capture_output=True, text=True)
            if r.returncode != 0:
                raise RuntimeError(f"bash -n failed on {name}:\n{r.stderr}")
    print(f"  [PASS] Pure LF + QNX POSIX lint + bash -n OK on {len(scripts)} scripts")


def write_zip_entry(zf: zipfile.ZipFile, arcname: str, data: bytes, is_exec: bool = False) -> None:
    zi = zipfile.ZipInfo(arcname)
    zi.date_time = (2027, 1, 2, 15, 0, 0)
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.external_attr = ((0o100755 if is_exec else 0o100644) & 0xFFFF) << 16
    zf.writestr(zi, data)


def scan_privacy(label: str, blob: bytes, findings: list) -> None:
    for rx, desc in FORBIDDEN_PRIVACY_PATTERNS:
        m = rx.search(blob)
        if m:
            findings.append(f"{label}: {desc} ({m.group(0)!r})")


def verify_modkit_and_zip(zip_path: str, expected_modkit: dict) -> str:
    findings = []
    with zipfile.ZipFile(zip_path, "r") as zf:
        names = set(zf.namelist())
        for k, want in expected_modkit.items():
            if k not in names or zf.read(k) != want:
                raise RuntimeError(f"{zip_path}: ModKit signed mismatch on {k}")
        for info in zf.infolist():
            fn = info.filename
            if "__MACOSX" in fn or ".DS_Store" in fn or "/._" in fn or fn.startswith("._"):
                raise RuntimeError(f"{zip_path}: macOS junk {fn}")
            if "/Post/" in fn or fn.endswith("/Post"):
                raise RuntimeError(f"{zip_path}: forbidden empty Post/ {fn}")
            if fn.endswith("/"):
                continue
            blob = zf.read(fn)
            if fn.endswith((".sh", ".mnf", ".cks", ".conf")) or fn.endswith("installer.txt"):
                assert b"\r" not in blob, f"{zip_path}!{fn}: CR detected"
            if fn.endswith((".sh", ".txt", ".md", ".conf")):
                scan_privacy(f"{os.path.basename(zip_path)}!{fn}", blob, findings)
    if findings:
        raise RuntimeError(f"Privacy audit FAILED on {zip_path}:\n  " + "\n  ".join(findings))
    return _sha256_file(zip_path)


def run_mcf_roundtrip_proof(host_patcher: str, oem_mcf_dir: str) -> None:
    print("\n================ HOST MCF & I18N ROUND-TRIP ISOLATION PROOF ================")
    src_mcf = os.path.join(oem_mcf_dir, "images.mcf")
    ref_mcf = open(src_mcf, "rb").read()
    _, ref_entries = parse_mcf_toc(ref_mcf)
    ref_blocks = {eid: ref_mcf[off : off + sz] for _, eid, off, sz in ref_entries}

    with tempfile.TemporaryDirectory(prefix="hc13_rt_") as td:
        inst_mcf = os.path.join(td, "after_hicar.mcf")
        rest_mcf = os.path.join(td, "after_uninstall.mcf")
        pure_oem_mcf = os.path.join(td, "pure_oem.mcf")

        subprocess.check_call([host_patcher, "apply-mcf", src_mcf, OEM_ML_HMCF, pure_oem_mcf])
        subprocess.check_call([host_patcher, "apply-mcf", src_mcf, HICAR_HMCF, inst_mcf])
        subprocess.check_call([host_patcher, "verify-mcf", inst_mcf])
        inst_bytes = open(inst_mcf, "rb").read()
        _, inst_entries = parse_mcf_toc(inst_bytes)
        inst_blocks = {eid: inst_bytes[off : off + sz] for _, eid, off, sz in inst_entries}

        assert len(inst_blocks) == len(ref_blocks) == 3441
        changed_ids = {eid for eid in ref_blocks if ref_blocks[eid] != inst_blocks[eid]}
        assert changed_ids == set(HICAR_MCF_SPECS.keys())
        assert not (changed_ids & FORBIDDEN_IDS)
        print("  [PASS] Exact 11 MirrorLink IDs changed; all 3,430 other blocks 100% byte-identical!")

        subprocess.check_call([host_patcher, "apply-mcf", inst_mcf, OEM_ML_HMCF, rest_mcf])
        assert _sha256_file(rest_mcf) == _sha256(ref_mcf)
        print("  [PASS] Uninstall restores ONLY MirrorLink -> 100% SHA-256 identical to pre-HiCar ICCOA images.mcf!")

        for rname in ("zh_CN.res", "en_US.res", "default.res", "zh_HK.res", "zh_TW.res"):
            src_r = os.path.join(oem_mcf_dir, rname)
            app_r = os.path.join(td, rname + ".hi")
            bak_r = os.path.join(td, rname + ".re")
            subprocess.check_call([host_patcher, "apply-res", src_r, HRES_BIN, rname, app_r])
            subprocess.check_call([host_patcher, "restore-res", app_r, HRES_BIN, rname, bak_r])
            assert _sha256_file(bak_r) == _sha256_file(src_r)
        print("  [PASS] All 5 i18n .res packs round-trip 100% SHA-256 bit-identical!")


def run_usb_e2e_sandbox(bash_bin: str, host_patcher: str, oem_mcf_dir: str) -> None:
    print("\n================ 4-SCENARIO FULL-CHAIN E2E SANDBOX (v2.0.14) ================")
    oem_si = '{\n    ## CarPlay rule\n    "ignoredDeviceList": [\n        "0x05ac:0x12a8"\n    ]\n}\n'
    iccoa_si = '{\n    ## CarPlay & ICCOA rules\n    "ignoredDeviceList": [\n        "0x05ac:0x12a8",\n        "0x2d95:*"\n    ]\n}\n'
    oem_bp = 'Bundle.Startup.Lateload = 97,98\nBundle.Name.97 = Foo\nBundle.Activator.97 = foo.Act\nBundle.Name.98 = Bar\nBundle.Activator.98 = bar.Act\n'
    iccoa_bp = oem_bp.replace("97,98", "97,98,111") + "# VWICCOABridge\nBundle.Name.111 = VWICCOABridge\nBundle.Activator.111 = vwiccoa.Activator\n"
    src_mcf = os.path.join(oem_mcf_dir, "images.mcf")

    def make_env(td, name, with_iccoa: bool):
        root = os.path.join(td, name)
        app = os.path.join(root, "mnt_app")
        sys_d = os.path.join(root, "mnt_system")
        per = os.path.join(root, "mnt_persist_new")
        ota = os.path.join(root, "mnt_ota")
        tmp = os.path.join(root, "tmp")
        skin_live = os.path.join(app, "eso", "hmi", "lsd", "Resources", "skin3")
        for d in (
            os.path.join(app, "eso", "bin", "apps"),
            os.path.join(app, "eso", "hmi", "lsd", "jars"),
            os.path.join(app, "eso", "hmi", "lsd", "config"),
            os.path.join(skin_live, "i18n"),
            os.path.join(sys_d, "etc", "eso", "production"),
            per,
            os.path.join(ota, "modkit", "Mods"),
            tmp,
        ):
            os.makedirs(d, exist_ok=True)
        open(os.path.join(sys_d, "etc", "eso", "production", "smartphone_integrator.json"), "w", encoding="utf-8", newline="\n").write(iccoa_si if with_iccoa else oem_si)
        open(os.path.join(app, "eso", "hmi", "lsd", "config", "bundles.properties"), "w", encoding="utf-8", newline="\n").write(iccoa_bp if with_iccoa else oem_bp)
        if with_iccoa:
            os.makedirs(os.path.join(app, "eso", "bin", "apps", "touareg_iccoa"), exist_ok=True)
            open(os.path.join(app, "eso", "bin", "apps", "touareg_iccoa", "touareg_iccoacd"), "wb").write(b"ICCOA_MOCK")
            open(os.path.join(app, "eso", "hmi", "lsd", "jars", "VWICCOABridge.jar"), "wb").write(b"PK\x03\x04ICCOA")
            shutil.copy2(src_mcf, os.path.join(skin_live, "images.mcf"))
        else:
            subprocess.check_call([host_patcher, "apply-mcf", src_mcf, OEM_ML_HMCF, os.path.join(skin_live, "images.mcf")], stdout=subprocess.DEVNULL)
        for fn in ("zh_CN.res", "en_US.res", "default.res", "zh_HK.res", "zh_TW.res"):
            shutil.copy2(os.path.join(oem_mcf_dir, fn), os.path.join(skin_live, "i18n", fn))

        env = os.environ.copy()
        env.update({
            "HICAR20_APP_ROOT": to_msys(app),
            "HICAR20_SYS_ROOT": to_msys(sys_d),
            "HICAR20_PERSIST_ROOT": to_msys(per),
            "HICAR20_OTA_ROOT": to_msys(ota),
            "HICAR20_TMP_ROOT": to_msys(tmp),
            "HICAR20_SKIP_MOUNT": "1",
            "HICAR20_SKIP_RESTART": "1",
            "HICAR20_SKIP_EXEC": "1",
            "HICAR_SKIN_PATCHER_BIN": to_msys(host_patcher),
            "OEM": "VW",
        })
        return app, sys_d, per, ota, skin_live, env

    with tempfile.TemporaryDirectory(prefix="hc13_e2e_") as td:
        ext_i = os.path.join(td, "ext_i")
        ext_u = os.path.join(td, "ext_u")
        zipfile.ZipFile(OUT_INSTALL_ZIP).extractall(ext_i)
        zipfile.ZipFile(OUT_UNINSTALL_ZIP).extractall(ext_u)
        upd_i = os.path.join(ext_i, "Mods", "VW_HiCar", "Update", "install.sh")
        upd_u = os.path.join(ext_u, "Mods", "VW_HiCar", "Update", "uninstall.sh")

        inst_txt = open(os.path.join(ext_i, "Mods", "VW_HiCar", "Update", "payload", "install_hicar.sh"), encoding="utf-8").read()
        assert 'EXPECT_BIN_VER="2.0.14"' in inst_txt

        # 1. ICCOA + CarPlay coexistence install
        app, sys_d, per, ota, skin_live, env = make_env(td, "coexist", True)
        pre_mcf = _sha256_file(os.path.join(skin_live, "images.mcf"))
        pre_zh = _sha256_file(os.path.join(skin_live, "i18n", "zh_CN.res"))
        r1 = subprocess.run([bash_bin, to_msys(upd_i)], env=env, capture_output=True, text=True)
        if r1.returncode != 0 or "[USB INSTALL OK] VW_HiCar v2.0.14 (icon=installed_style1_hd_v1.1)" not in r1.stdout:
            raise RuntimeError(f"Scenario 1 FAILED:\n{r1.stdout}\n{r1.stderr}")
        post_mcf = _sha256_file(os.path.join(skin_live, "images.mcf"))
        assert post_mcf != pre_mcf
        assert os.path.isfile(os.path.join(app, "eso", "bin", "apps", "touareg_hicar", "icon_on_mirrorlink"))
        assert os.path.isfile(os.path.join(app, "eso", "hmi", "lsd", "jars", "VWICCOABridge.jar"))
        assert os.path.isfile(os.path.join(ota, "modkit", "Mods", "VW_HiCar", "Persist", "install.sh"))
        print("  [PASS] Scenario 1: ICCOA+CarPlay full-chain install OK (v2.0.14 core + Persist + Style 1 icon)")

        # 2. Re-flash idempotency
        orig_bak = _sha256_file(os.path.join(per, "backup", "images.mcf.orig"))
        r2 = subprocess.run([bash_bin, to_msys(upd_i)], env=env, capture_output=True, text=True)
        assert r2.returncode == 0 and _sha256_file(os.path.join(skin_live, "images.mcf")) == post_mcf
        assert _sha256_file(os.path.join(per, "backup", "images.mcf.orig")) == orig_bak
        print("  [PASS] Scenario 2: Re-flash idempotency OK")

        # 3. ICCOA + CarPlay coexistence lossless uninstall
        r3 = subprocess.run([bash_bin, to_msys(upd_u)], env=env, capture_output=True, text=True)
        if r3.returncode != 0 or "icon=restored_to_oem" not in r3.stdout:
            raise RuntimeError(f"Scenario 3 FAILED:\n{r3.stdout}\n{r3.stderr}")
        assert _sha256_file(os.path.join(skin_live, "images.mcf")) == pre_mcf
        assert _sha256_file(os.path.join(skin_live, "i18n", "zh_CN.res")) == pre_zh
        si_un = open(os.path.join(sys_d, "etc", "eso", "production", "smartphone_integrator.json"), encoding="utf-8").read()
        for k in ("0x05ac:0x12a8", "0x2d95:*", "0x0bda:0x8771"):
            assert k in si_un
        for g in ("0x12d1:*", "0x339b:*"):
            assert g not in si_un
        assert not os.path.exists(os.path.join(app, "eso", "bin", "apps", "touareg_hicar"))
        print("  [PASS] Scenario 3: Full-chain uninstall restored exact pre-HiCar state & kept ICCOA/CarPlay/0x0bda:0x8771!")

        # 4. Pure-OEM install
        app4, sys4, _per4, _ota4, skin4, env4 = make_env(td, "oem", False)
        pre4 = _sha256_file(os.path.join(skin4, "images.mcf"))
        r4 = subprocess.run([bash_bin, to_msys(upd_i)], env=env4, capture_output=True, text=True)
        assert r4.returncode == 0 and "icon=installed_style1_hd_v1.1" in r4.stdout
        assert _sha256_file(os.path.join(skin4, "images.mcf")) != pre4
        assert os.path.isfile(os.path.join(app4, "eso", "bin", "apps", "touareg_hicar", "icon_on_mirrorlink"))
        print("  [PASS] Scenario 4: Pure-OEM full-chain install OK!")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base-zip", required=True, help="Path to signed v2.0.12 USB release ZIP")
    ap.add_argument("--host-patcher", default="", help="Optional host hicar_skin_patcher_host.exe for MCF/E2E tests")
    ap.add_argument("--oem-mcf-dir", default="", help="Optional dir with P2878 images.mcf & 5 .res files for round-trip/E2E tests")
    args = ap.parse_args()

    os.makedirs(DIST_DIR, exist_ok=True)
    bash_bin = find_git_bash()

    # 1. Verify binary & HMCF icons
    qnx_bin_b = open(QNX_BIN, "rb").read()
    assert b"2.0.14" in qnx_bin_b and b"2.0.12" not in qnx_bin_b, "build/qnx/touareg_hicard must be v2.0.14!"
    audit_all_11_hmcf_icons(HICAR_HMCF)

    # 2. Sync single-source-of-truth scripts into deploy/modkit_usb/
    upd_inst_b = UPDATE_INSTALL_SH.replace("\r\n", "\n").encode("utf-8")
    upd_unin_b = UPDATE_UNINSTALL_SH.replace("\r\n", "\n").encode("utf-8")
    inst_icon_b = INSTALL_ICON_SH.replace("\r\n", "\n").encode("utf-8")
    unin_icon_b = UNINSTALL_ICON_SH.replace("\r\n", "\n").encode("utf-8")
    open(os.path.join(DEPLOY_DIR, "modkit_usb", "update_install.sh"), "wb").write(upd_inst_b)
    open(os.path.join(DEPLOY_DIR, "modkit_usb", "update_uninstall.sh"), "wb").write(upd_unin_b)

    # Load deploy scripts from current main (v2.0.14)
    deploy_payloads = {
        "install_hicar.sh": (open(os.path.join(DEPLOY_DIR, "install_hicar.sh"), "rb").read(), True),
        "uninstall_hicar.sh": (open(os.path.join(DEPLOY_DIR, "uninstall_hicar.sh"), "rb").read(), True),
        "status_hicar.sh": (open(os.path.join(DEPLOY_DIR, "status_hicar.sh"), "rb").read(), True),
        "rollback_hicar_v20.sh": (open(os.path.join(DEPLOY_DIR, "rollback_hicar_v20.sh"), "rb").read(), True),
        "modkit_persist_install.sh": (open(os.path.join(DEPLOY_DIR, "modkit_persist_install.sh"), "rb").read(), True),
        "cluster_map.conf": (open(os.path.join(DEPLOY_DIR, "cluster_map.conf"), "rb").read(), False),
    }

    lint_and_syntax_check(bash_bin, {
        "update_install.sh": upd_inst_b,
        "update_uninstall.sh": upd_unin_b,
        "install_hicar_icon.sh": inst_icon_b,
        "uninstall_hicar_icon.sh": unin_icon_b,
        **{k: v[0] for k, v in deploy_payloads.items() if k.endswith(".sh")},
    })

    # 3. Skin pack payload (Style 1 HD v1.1)
    skin_files = {
        "hicar_skin_patcher": (open(QNX_PATCHER, "rb").read(), True),
        "hicar_mcf_blocks.bin": (open(HICAR_HMCF, "rb").read(), False),
        "oem_ml_blocks.bin": (open(OEM_ML_HMCF, "rb").read(), False),
        "hicar_res_patches.bin": (open(HRES_BIN, "rb").read(), False),
        "install_hicar_icon.sh": (inst_icon_b, True),
        "uninstall_hicar_icon.sh": (unin_icon_b, True),
    }
    skin_files["FILE_SIZES"] = ("".join(f"{len(b)} {n}\n" for n, (b, _) in sorted(skin_files.items())).encode("utf-8"), False)
    skin_files["SHA256SUMS"] = ("".join(f"{_sha256(b)}  {n}\n" for n, (b, _) in sorted(skin_files.items())).encode("utf-8"), False)

    # 4. Read unmodified signed ModKit Data/Meta + VWHicarBridge.jar + LICENSE/Logs from v2.0.12 ZIP
    modkit_files = {}
    base_extra = {}
    with zipfile.ZipFile(args.base_zip, "r") as zsrc:
        for info in zsrc.infolist():
            fn = info.filename
            if fn.endswith("/"):
                continue
            raw = zsrc.read(fn)
            if fn.startswith("Data/") or fn.startswith("Meta/"):
                modkit_files[fn] = raw
            elif fn in ("LICENSE.txt", "LICENSE_MH2P_SD_MODKIT.md", "Logs/README.txt", "Mods/VW_HiCar/Update/payload/VWHicarBridge.jar"):
                base_extra[fn] = raw
    assert len(modkit_files) == 15, f"Expected 15 ModKit files, got {len(modkit_files)}"
    jar_bytes = base_extra["Mods/VW_HiCar/Update/payload/VWHicarBridge.jar"]
    print(f"  [BASE OK] v2.0.12 ModKit 15 files + VWHicarBridge.jar ({len(jar_bytes):,d} B)")

    win_inst_readme = b"\xef\xbb\xbf" + INSTALL_README_TXT.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")
    win_unin_readme = b"\xef\xbb\xbf" + UNINSTALL_README_TXT.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")

    # Package 1: Full USB Install / Upgrade ZIP
    with zipfile.ZipFile(OUT_INSTALL_ZIP, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for rel, data in sorted(modkit_files.items()):
            write_zip_entry(zout, rel, data, is_exec=rel.endswith(".sh") or rel.endswith("/fecswap"))
        for fn in ("LICENSE.txt", "LICENSE_MH2P_SD_MODKIT.md", "Logs/README.txt"):
            if fn in base_extra:
                write_zip_entry(zout, fn, base_extra[fn])
        write_zip_entry(zout, "Mods/VW_HiCar/Persist/install.sh", deploy_payloads["modkit_persist_install.sh"][0], is_exec=True)
        write_zip_entry(zout, "Mods/VW_HiCar/Update/install.sh", upd_inst_b, is_exec=True)
        write_zip_entry(zout, "Mods/VW_HiCar/Update/uninstall.sh", upd_unin_b, is_exec=True)
        write_zip_entry(zout, "Mods/VW_HiCar/Update/payload/touareg_hicard", qnx_bin_b, is_exec=True)
        write_zip_entry(zout, "Mods/VW_HiCar/Update/payload/VWHicarBridge.jar", jar_bytes, is_exec=False)
        for pfn, (pblob, px) in sorted(deploy_payloads.items()):
            write_zip_entry(zout, f"Mods/VW_HiCar/Update/payload/{pfn}", pblob, is_exec=px)
        for sfn, (sblob, sx) in sorted(skin_files.items()):
            write_zip_entry(zout, f"Mods/VW_HiCar/Update/payload/skin/{sfn}", sblob, is_exec=sx)
        write_zip_entry(zout, "使用说明.txt", win_inst_readme)

    # Package 2: Full USB Lossless Uninstall ZIP
    with zipfile.ZipFile(OUT_UNINSTALL_ZIP, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for rel, data in sorted(modkit_files.items()):
            write_zip_entry(zout, rel, data, is_exec=rel.endswith(".sh") or rel.endswith("/fecswap"))
        write_zip_entry(zout, "Logs/README.txt", base_extra["Logs/README.txt"])
        write_zip_entry(zout, "Mods/VW_HiCar/uninstall.txt", b"uninstall\n")
        write_zip_entry(zout, "Mods/VW_HiCar/Update/uninstall.sh", upd_unin_b, is_exec=True)
        write_zip_entry(zout, "Mods/VW_HiCar/Update/payload/uninstall_hicar.sh", deploy_payloads["uninstall_hicar.sh"][0], is_exec=True)
        for sfn in ("hicar_skin_patcher", "oem_ml_blocks.bin", "hicar_res_patches.bin", "uninstall_hicar_icon.sh"):
            write_zip_entry(zout, f"Mods/VW_HiCar/Update/payload/skin/{sfn}", skin_files[sfn][0], is_exec=skin_files[sfn][1])
        write_zip_entry(zout, "一键卸载说明.txt", win_unin_readme)
        if "LICENSE.txt" in base_extra:
            write_zip_entry(zout, "LICENSE.txt", base_extra["LICENSE.txt"])

    # Package 3: Standalone HD icon TAR (POSIX ustar)
    tar_prefix = f"touareg_hicar_hd_icon_v{ICON_VER}"
    with tarfile.open(OUT_ICON_TAR, "w", format=tarfile.USTAR_FORMAT) as tf:
        for sfn, (sblob, sx) in sorted(skin_files.items()):
            ti = tarfile.TarInfo(f"{tar_prefix}/{sfn}")
            ti.size = len(sblob)
            ti.mode = 0o755 if sx else 0o644
            ti.mtime = 1798873200
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            tf.addfile(ti, io.BytesIO(sblob))

    sha_inst = verify_modkit_and_zip(OUT_INSTALL_ZIP, modkit_files)
    sha_unin = verify_modkit_and_zip(OUT_UNINSTALL_ZIP, modkit_files)
    sha_tar = _sha256_file(OUT_ICON_TAR)

    sha_txt = (
        f"{sha_inst}  {os.path.basename(OUT_INSTALL_ZIP)}\n"
        f"{sha_unin}  {os.path.basename(OUT_UNINSTALL_ZIP)}\n"
        f"{sha_tar}  {os.path.basename(OUT_ICON_TAR)}\n"
    )
    open(OUT_SHA_TXT, "wb").write(sha_txt.encode("utf-8"))
    print("  [PASS] ModKit 15-file SHA-1, LF, macOS-clean & Privacy audits OK!")

    if args.host_patcher and args.oem_mcf_dir:
        run_mcf_roundtrip_proof(args.host_patcher, args.oem_mcf_dir)
        run_usb_e2e_sandbox(bash_bin, args.host_patcher, args.oem_mcf_dir)

    print("\n================ v2.0.14 RELEASE SUMMARY ================")
    for p, hx in (
        (OUT_INSTALL_ZIP, sha_inst),
        (OUT_UNINSTALL_ZIP, sha_unin),
        (OUT_ICON_TAR, sha_tar),
    ):
        print(f"  {os.path.basename(p):48s} {os.path.getsize(p):10,d} B  {hx}")
    print(f"  {os.path.basename(OUT_SHA_TXT):48s} {os.path.getsize(OUT_SHA_TXT):10,d} B  {_sha256_file(OUT_SHA_TXT)}")
    print("=========================================================")
    return 0


if __name__ == "__main__":
    sys.exit(main())
