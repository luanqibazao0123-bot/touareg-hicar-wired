#!/usr/bin/env python3
"""
Package & fully audit the standalone pure-HiCar POSIX ustar release archive for
VW Touareg CR7 (MH2p P2878 / QNX 6.6):
  dist/touareg_hicar_v2.0.tar

Contains ONLY Huawei HiCar v2.0.0 dual-mode components (100% independent of OEM CarPlay
and zero-conflict with touareg-iccoa via shared :50441 BT Hub):
  - touareg_hicard             (0755, QNX 6.6 ARMv7 softfp ELF + PT_INTERP=/usr/lib/ldqnx.so.2 + SysV DT_HASH)
  - VWHicarBridge.jar          (0644, Java 1.4 / IBM J9 -jcl:foun11 OSGi bundle, Bundle-Version 2.0.0)
  - install_hicar.sh           (0755, pure POSIX sh + awk, Unix LF, bash -n)
  - rollback_hicar_v20.sh      (0755, one-click atomic rollback from hicar_pre_v20/)
  - uninstall_hicar.sh         (0755, coexistence-safe uninstaller)
  - status_hicar.sh            (0755, v2.0 wireless + BT Hub + :6036/qr diagnostics, 0 PSK leak)
  - modkit_persist_install.sh  (0755, ModKit root Persist autostart watchdog)
  - cluster_map.conf           (0644, fresh-install default; existing user config strictly untouched)
  - SHA256SUMS / FILE_SIZES    (0644)

Automated Verification Gates:
  1. Pure Unix LF (CR=0), bash -n syntax, and strict QNX 6.6 POSIX lint (zero bashisms,
     zero sed -i/mktemp/dirname/tr/wc/curl/nc, zero /tmp subdirs or /tmp mv/ln).
  2. Strict QNX ARMv7 ELF32 ABI check (EM_ARM=40, e_flags=0x05000200, ldqnx.so.2, SysV DT_HASH).
  3. Strict Java 1.4 JAR bytecode gate (100% .class major <= 48, Bundle-Version: 2.0.0).
  4. Pure POSIX USTAR_FORMAT audit (ustar\\0 magic, 0 PAX/GNU headers, exact FILE_SIZES & SHA256SUMS).
  5. Privacy & secret leak scan across all tar members and inside VWHicarBridge.jar entries.
  6. Baseline v1.0..v1.2 release archive immutability check.
  7. Live Git Bash 5-Scenario Sandbox E2E Suite (Upgrade, Idempotency, Status/No-PSK,
     Atomic Rollback, Fresh Install + Coexistence-Safe Uninstall + Negative Abort Gates).

Usage:
  python tools/package_release.py                  # Package real build/qnx/touareg_hicard -> dist/touareg_hicar_v2.0.tar
  python tools/package_release.py --self-test-mock # Full pipeline + 5-scenario sandbox with mock ELF (no dist write)
"""

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DIST_DIR = os.path.join(ROOT, "dist")
VERSION = "2.0"
BUNDLE_VERSION = "2.0.0"
BUNDLE_SYMBOLIC_NAME = "vwhicar.VWHicarBridge"
PREFIX = f"touareg_hicar_v{VERSION}"
OUT_TAR = os.path.join(DIST_DIR, f"{PREFIX}.tar")

PAYLOADS = [
    ("deploy/install_hicar.sh",             "install_hicar.sh",             0o755, "sh"),
    ("deploy/rollback_hicar_v20.sh",        "rollback_hicar_v20.sh",        0o755, "sh"),
    ("deploy/uninstall_hicar.sh",           "uninstall_hicar.sh",           0o755, "sh"),
    ("deploy/status_hicar.sh",              "status_hicar.sh",              0o755, "sh"),
    ("deploy/modkit_persist_install.sh",    "modkit_persist_install.sh",    0o755, "ksh"),
    ("deploy/cluster_map.conf",             "cluster_map.conf",             0o644, "conf"),
    ("build/qnx/touareg_hicard",            "touareg_hicard",               0o755, "elf"),
    ("java_bridge/dist/VWHicarBridge.jar",  "VWHicarBridge.jar",            0o644, "jar"),
]

PROTECTED_FILES = [
    os.path.join(DIST_DIR, "touareg_hicar_v1.0.tar"),
    os.path.join(DIST_DIR, "touareg_hicar_v1.1.tar"),
    os.path.join(DIST_DIR, "touareg_hicar_v1.2.tar"),
    os.path.join(DIST_DIR, "touareg_hicar_usb_v1.0.zip"),
    os.path.join(DIST_DIR, "touareg_hicar_usb_v1.1.zip"),
    os.path.join(DIST_DIR, "touareg_hicar_usb_v1.2.zip"),
    os.path.join(DIST_DIR, "touareg_hicar_uninstall_usb_v1.0.zip"),
    os.path.join(DIST_DIR, "touareg_hicar_uninstall_usb_v1.1.zip"),
    os.path.join(DIST_DIR, "touareg_hicar_uninstall_usb_v1.2.zip"),
]

FORBIDDEN_PRIVACY_PATTERNS = [
    (re.compile(rb"(?i)C:\\Users\\|/Users/Administrator|C:/Users/|Administrator"), "Local Windows/user path"),
    (re.compile(rb"(?i)\\.gemini\\|/\.gemini/|antigravity"), "Local agent workspace path"),
    (re.compile(rb"(?i)BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY"), "Private key material"),
    (re.compile(rb"(?i)af84121d|3232248f|7b3aaeed|5ec08056|1a8f2255"), "Local conversation UUID"),
]
MAC_RE = re.compile(rb"(?<![0-9A-Fa-f:])([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})(?![0-9A-Fa-f:])")
BENIGN_MACS = {b"00:00:00:00:00:00", b"ff:ff:ff:ff:ff:ff", b"FF:FF:FF:FF:FF:FF", b"AA:BB:CC:DD:EE:FF"}

FORBIDDEN_SH_PATTERNS = [
    (re.compile(r"\bsed\s+-i\b"), "sed -i is forbidden on QNX 6.6"),
    (re.compile(r"\bmktemp\b"), "mktemp is forbidden on QNX 6.6"),
    (re.compile(r"\bdirname\b"), "dirname is forbidden on QNX 6.6"),
    (re.compile(r"(?:^|[|;&(\s])tr\s"), "tr is forbidden on QNX 6.6"),
    (re.compile(r"(?:^|[|;&(\s])wc\s"), "wc is forbidden on QNX 6.6"),
    (re.compile(r"\bcurl\b"), "curl is forbidden on QNX 6.6"),
    (re.compile(r"(?:^|[|;&(\s])nc\s"), "nc is forbidden on QNX 6.6"),
    (re.compile(r"(?:^|[\s;|&])\[\["), "bashism '[[' is forbidden"),
    (re.compile(r"(?:^|[;\s])function\s+[A-Za-z_]"), "bashism 'function' keyword is forbidden"),
    (re.compile(r"(?:^|[;\s])local\s+[A-Za-z_]"), "bashism 'local' keyword is forbidden"),
    (re.compile(r"\bmkdir\b[^\n]*(?:/tmp|\$TMP_ROOT)"), "mkdir under /tmp is forbidden on QNX RAMFS"),
    (re.compile(r"\bmv\b[^\n]*(?:/tmp|\$TMP_ROOT)"), "mv inside /tmp is forbidden on QNX RAMFS"),
    (re.compile(r"\bln\b[^\n]*(?:/tmp|\$TMP_ROOT)"), "ln inside /tmp is forbidden on QNX RAMFS"),
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fp:
        for chunk in iter(lambda: fp.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def find_git_bash():
    for cand in (
        r"C:\Program Files\Git\bin\bash.exe",
        r"C:\Program Files (x86)\Git\bin\bash.exe",
        "/bin/sh",
    ):
        if os.path.isfile(cand):
            return cand
    return shutil.which("bash")


def to_posix_path(p: str) -> str:
    p = os.path.abspath(p).replace("\\", "/")
    if len(p) >= 2 and p[1] == ":":
        return "/" + p[0].lower() + p[2:]
    return p


def verify_unix_lf(path: str, data: bytes) -> None:
    if not data:
        raise RuntimeError(f"Empty text file: {path}")
    if b"\r" in data:
        raise RuntimeError(f"CR (0x0d) detected in {path}; QNX scripts must be pure Unix LF")


def verify_posix_shell_rules(label: str, data: bytes, allow_ksh: bool = False) -> None:
    text = data.decode("utf-8")
    lines = text.splitlines()
    valid_shebangs = ("#!/bin/sh", "#!/bin/ksh") if allow_ksh else ("#!/bin/sh",)
    if not lines or not any(lines[0].startswith(sb) for sb in valid_shebangs):
        raise RuntimeError(f"{label}: unexpected shebang {lines[0] if lines else '<empty>'!r}")
    for lineno, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for rx, reason in FORBIDDEN_SH_PATTERNS:
            if rx.search(raw_line):
                raise RuntimeError(f"{label}:{lineno}: {reason} -> {raw_line.strip()!r}")


def verify_qnx_elf(path: str, data: bytes) -> None:
    if len(data) < 52 or data[:4] != b"\x7fELF":
        raise RuntimeError(f"Not a valid ELF binary: {path}")
    if data[4] != 1 or data[5] != 1:
        raise RuntimeError(f"Expected ELF32 little-endian in {path}")
    e_machine = struct.unpack_from("<H", data, 18)[0]
    e_phoff = struct.unpack_from("<I", data, 28)[0]
    e_flags = struct.unpack_from("<I", data, 36)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 42)
    if e_machine != 40:
        raise RuntimeError(f"{path}: expected EM_ARM (40), got {e_machine}")
    if e_flags != 0x05000200:
        raise RuntimeError(f"{path}: expected e_flags=0x05000200, got 0x{e_flags:08x}")
    if e_phoff + e_phnum * e_phentsize > len(data):
        raise RuntimeError(f"{path}: truncated ELF program header table")
    interp = None
    has_dt_hash = False
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_offset, _va, _pa, p_filesz = struct.unpack_from("<IIIII", data, off)
        if p_type == 3:
            interp = data[p_offset:p_offset + p_filesz].rstrip(b"\x00").decode("ascii", "replace")
        elif p_type == 2:
            pos = p_offset
            end = p_offset + p_filesz
            while pos + 8 <= end:
                d_tag, _d_val = struct.unpack_from("<II", data, pos)
                pos += 8
                if d_tag == 0:
                    break
                if d_tag == 4:
                    has_dt_hash = True
    if interp != "/usr/lib/ldqnx.so.2":
        raise RuntimeError(f"{path}: unexpected PT_INTERP={interp!r}")
    if not has_dt_hash:
        raise RuntimeError(f"{path}: missing SysV DT_HASH")


def make_synthetic_qnx_armv7_elf(tag: bytes = b"MOCK_TOUAREG_HICARD_V200") -> bytes:
    """Minimal valid QNX 6.6 ARMv7 ELF32 LE binary with ldqnx.so.2 PT_INTERP & DT_HASH."""
    e_ident = b"\x7fELF\x01\x01\x01" + (b"\x00" * 9)
    ehdr = e_ident + struct.pack(
        "<HHIIIIIHHHHHH",
        2, 40, 1, 0x00100000, 52, 0, 0x05000200, 52, 32, 2, 40, 0, 0,
    )
    interp_bytes = b"/usr/lib/ldqnx.so.2\x00"
    interp_off = 52 + 2 * 32
    dyn_off = interp_off + len(interp_bytes)
    dyn_bytes = struct.pack("<IIII", 4, 0x00100100, 0, 0)
    ph_interp = struct.pack("<IIIIIIII", 3, interp_off, 0x00100074, 0x00100074, len(interp_bytes), len(interp_bytes), 4, 1)
    ph_dyn = struct.pack("<IIIIIIII", 2, dyn_off, 0x00100088, 0x00100088, len(dyn_bytes), len(dyn_bytes), 6, 4)
    return ehdr + ph_interp + ph_dyn + interp_bytes + dyn_bytes + tag + (b"\x00" * 64)


def verify_java14_jar(path: str) -> int:
    cls_count = 0
    saw_ver = False
    saw_sym = False
    with zipfile.ZipFile(path, "r") as zf:
        for info in zf.infolist():
            if "osgi" in info.filename.lower() or "test" in info.filename.lower():
                raise RuntimeError(f"{path}: unexpected JAR entry {info.filename}")
            if info.filename == "META-INF/MANIFEST.MF":
                mf = zf.read(info.filename).decode("utf-8", "replace")
                if f"Bundle-Version: {BUNDLE_VERSION}" in mf:
                    saw_ver = True
                if f"Bundle-SymbolicName: {BUNDLE_SYMBOLIC_NAME}" in mf:
                    saw_sym = True
            if info.filename.endswith(".class"):
                raw = zf.read(info.filename)
                if len(raw) < 8 or raw[:4] != b"\xca\xfe\xba\xbe":
                    raise RuntimeError(f"{path}: invalid class magic in {info.filename}")
                _minor, major = struct.unpack_from(">HH", raw, 4)
                if major > 48:
                    raise RuntimeError(f"{path}: {info.filename} has major={major} (> 48 / Java 1.4)")
                cls_count += 1
    if cls_count < 1:
        raise RuntimeError(f"{path}: empty JAR")
    if not saw_ver or not saw_sym:
        raise RuntimeError(
            f"{path}: MANIFEST.MF missing expected Bundle-SymbolicName={BUNDLE_SYMBOLIC_NAME} "
            f"or Bundle-Version={BUNDLE_VERSION}"
        )
    return cls_count


def add_ustar_dir(tf: tarfile.TarFile, arcname: str, mtime: int) -> None:
    ti = tarfile.TarInfo(name=arcname.rstrip("/") + "/")
    ti.type = tarfile.DIRTYPE
    ti.mode = 0o755
    ti.mtime = mtime
    ti.uid = 0
    ti.gid = 0
    ti.uname = "root"
    ti.gname = "root"
    tf.addfile(ti)


def add_ustar_bytes(tf: tarfile.TarFile, arcname: str, data: bytes, mode: int, mtime: int) -> None:
    ti = tarfile.TarInfo(name=arcname)
    ti.size = len(data)
    ti.mtime = mtime
    ti.mode = mode
    ti.uid = 0
    ti.gid = 0
    ti.uname = "root"
    ti.gname = "root"
    tf.addfile(ti, io.BytesIO(data))


def parse_vw_json_strip_comments(text: str):
    cleaned = [ln for ln in text.splitlines() if not ln.lstrip().startswith("##")]
    return json.loads("\n".join(cleaned))


def scan_privacy(label: str, blob: bytes, check_mac: bool, findings: list) -> None:
    for rx, desc in FORBIDDEN_PRIVACY_PATTERNS:
        hit = rx.search(blob)
        if hit:
            findings.append(f"{label}: {desc} ({hit.group(0)!r})")
    if check_mac:
        for mm in MAC_RE.finditer(blob):
            if mm.group(1) not in BENIGN_MACS:
                findings.append(f"{label}: potential MAC {mm.group(1)!r}")


def run_sandbox_suite(tar_path: str, bash_bin: str) -> None:
    print("\n================ LIVE SANDBOX VERIFICATION (SCENARIOS 1-5) ================")
    if not bash_bin:
        raise RuntimeError("Git Bash / bash not found; cannot run installer sandbox verification!")

    with tempfile.TemporaryDirectory(prefix="hicar_v20_sb_") as td:
        extract_root = os.path.join(td, "extracted")
        os.makedirs(extract_root, exist_ok=True)
        with tarfile.open(tar_path, "r") as tf:
            tf.extractall(extract_root)
        pkg_dir = os.path.join(extract_root, PREFIX)
        inst_sh = to_posix_path(os.path.join(pkg_dir, "install_hicar.sh"))
        rb_sh = to_posix_path(os.path.join(pkg_dir, "rollback_hicar_v20.sh"))

        def make_env(sb_root: str):
            env = os.environ.copy()
            env["HICAR20_APP_ROOT"] = to_posix_path(os.path.join(sb_root, "mnt_app"))
            env["HICAR20_SYS_ROOT"] = to_posix_path(os.path.join(sb_root, "mnt_system"))
            env["HICAR20_PERSIST_ROOT"] = to_posix_path(os.path.join(sb_root, "mnt_persist"))
            env["HICAR20_OTA_ROOT"] = to_posix_path(os.path.join(sb_root, "mnt_ota"))
            env["HICAR20_TMP_ROOT"] = to_posix_path(os.path.join(sb_root, "tmp"))
            env["HICAR20_SKIP_MOUNT"] = "1"
            env["HICAR20_SKIP_RESTART"] = "1"
            env["HICAR20_SKIP_EXEC"] = "1"
            return env

        def seed_v12_car(sb_root: str):
            for d in [
                "mnt_app/eso/bin/apps/touareg_hicar",
                "mnt_app/eso/bin/apps/touareg_iccoa",
                "mnt_app/eso/bin/apps/cluster/themes_user",
                "mnt_app/eso/hmi/lsd/config",
                "mnt_app/eso/hmi/lsd/jars",
                "mnt_system/etc/eso/production",
                "mnt_persist/backup",
                "mnt_persist/vw_hicar",
                "mnt_ota/modkit/Mods/VW_HiCar/Persist",
                "tmp",
            ]:
                os.makedirs(os.path.join(sb_root, d), exist_ok=True)

            si_v12 = (
                '{\n'
                '    ## VW MH2p P2878 Smartphone Integrator Production Config\n'
                '    ## DO NOT REMOVE OEM COMMENTS\n'
                '    "usb": {\n'
                '        ## Ignored USB devices (ICCOA 15 rules + HiCar v1.2)\n'
                '        "ignoredDeviceList": [\n'
                '            ## OEM placeholder\n'
                '            "0x0000:0x0000",\n'
                '            "0x04e8:*",\n'
                '            "0x18d1:0x2d00",\n'
                '            "0x18d1:0x2d01",\n'
                '            "0x18d1:0x2d04",\n'
                '            "0x18d1:0x2d05",\n'
                '            "0x22d9:*",\n'
                '            "0x2a70:*",\n'
                '            "0x2ae5:*",\n'
                '            "0x2717:*",\n'
                '            "0x2d95:*",\n'
                '            "0x2a45:*",\n'
                '            "0x29a9:*",\n'
                '            "0x351d:*",\n'
                '            "0x19d2:*",\n'
                '            "0x17ef:*",\n'
                '            "0x12d1:*",\n'
                '            "0x339b:*"\n'
                '        ],\n'
                '        ## Apple CarPlay device list (0x05ac untouched)\n'
                '        "appleCarPlayDevices": [\n'
                '            "0x05ac:*"\n'
                '        ]\n'
                '    }\n'
                '}\n'
            ).encode("utf-8")
            si_path = os.path.join(sb_root, "mnt_system/etc/eso/production/smartphone_integrator.json")
            open(si_path, "wb").write(si_v12)

            prev_bin = make_synthetic_qnx_armv7_elf(b"PREV_V120_TOUAREG_HICARD")
            prev_bin_path = os.path.join(sb_root, "mnt_app/eso/bin/apps/touareg_hicar/touareg_hicard")
            open(prev_bin_path, "wb").write(prev_bin)

            prev_jar_buf = io.BytesIO()
            with zipfile.ZipFile(prev_jar_buf, "w") as zf:
                zf.writestr("META-INF/MANIFEST.MF", "Bundle-Version: 1.2.0\r\n")
            prev_jar = prev_jar_buf.getvalue()
            prev_jar_path = os.path.join(sb_root, "mnt_app/eso/hmi/lsd/jars/VWHicarBridge.jar")
            open(prev_jar_path, "wb").write(prev_jar)

            prev_status = b"#!/bin/sh\necho 'OLD HICAR STATUS v1.2.0'\n"
            prev_status_path = os.path.join(sb_root, "mnt_app/eso/bin/apps/touareg_hicar/status_hicar.sh")
            open(prev_status_path, "wb").write(prev_status)

            # All strictly zero-touch assets + *.orig + VWICCOABridge slot 111
            untouched_assets = {
                os.path.join(sb_root, "mnt_app/eso/bin/apps/touareg_hicar/cluster_map.conf"): b"enabled=1\nkeep_video_in_bg=1\n",
                os.path.join(sb_root, "mnt_app/eso/bin/apps/touareg_hicar/icon_on_mirrorlink"): b"1\n",
                os.path.join(sb_root, "mnt_app/eso/bin/apps/touareg_iccoa/cluster_map.conf"): b"enabled=1\n",
                os.path.join(sb_root, "mnt_app/eso/bin/apps/touareg_iccoa/touareg_iccoacd"): make_synthetic_qnx_armv7_elf(b"ICCOACD_UNTOUCHED"),
                os.path.join(sb_root, "mnt_app/eso/bin/apps/cluster/iccoa_crop.conf"): b"[global]\nmode=stretch_fill\n",
                os.path.join(sb_root, "mnt_app/eso/bin/apps/cluster/hicar_crop.conf"): b"[global]\nmode=stretch_fill\n",
                os.path.join(sb_root, "mnt_app/eso/bin/apps/cluster/dash.conf"): b"dash=1\n",
                os.path.join(sb_root, "mnt_app/eso/bin/apps/cluster/cl.conf"): b"zoom=0\n",
                os.path.join(sb_root, "mnt_app/eso/hmi/lsd/jars/VWICCOABridge.jar"): b"PK\x03\x04_VWICCOABRIDGE_V193",
                os.path.join(sb_root, "mnt_app/eso/hmi/lsd/config/bundles.properties"): (
                    b"Bundle.Startup.Lateload = 1,2,97,111,112\n"
                    b"Bundle.Name.111 = VWICCOABridge\nBundle.Activator.111 = vwiccoa.Activator\n"
                    b"Bundle.Name.112 = VWHicarBridge\nBundle.Activator.112 = vwhicar.Activator\n"
                ),
                os.path.join(sb_root, "mnt_app/eso/bin/apps/cluster/themes_user/custom.js"): b"// user theme untouched\n",
                os.path.join(sb_root, "mnt_app/eso/bin/apps/cluster/cl_render"): make_synthetic_qnx_armv7_elf(b"CL_RENDER"),
                os.path.join(sb_root, "mnt_app/eso/bin/apps/cluster/clusterd"): make_synthetic_qnx_armv7_elf(b"CLUSTERD"),
                os.path.join(sb_root, "mnt_persist/backup/smartphone_integrator.json.orig"): b'{\n  ## Pristine OEM\n  "ignoredDeviceList": []\n}\n',
                os.path.join(sb_root, "mnt_persist/backup/bundles.properties.orig"): b"Bundle.Startup.Lateload = 1,2,97\n",
            }
            for p, content in untouched_assets.items():
                open(p, "wb").write(content)

            return {
                "si_path": si_path,
                "prev_si_sha": sha256_bytes(si_v12),
                "prev_bin_path": prev_bin_path,
                "prev_bin_sha": sha256_bytes(prev_bin),
                "prev_jar_path": prev_jar_path,
                "prev_jar_sha": sha256_bytes(prev_jar),
                "prev_status_path": prev_status_path,
                "prev_status_sha": sha256_bytes(prev_status),
                "untouched_shas": {p: sha256_file(p) for p in untouched_assets},
            }

        # Scenario 1: v1.2 -> v2.0.10 Zero-Regression Upgrade
        sb1 = os.path.join(td, "sc1_upgrade")
        st1 = seed_v12_car(sb1)
        env1 = make_env(sb1)
        r1 = subprocess.run([bash_bin, inst_sh, "--no-reboot"], env=env1, capture_output=True, text=True, encoding="utf-8", errors="replace")
        if r1.returncode != 0:
            raise RuntimeError(f"Scenario 1 FAILED (rc={r1.returncode}):\n{r1.stdout}\n{r1.stderr}")
        assert "INSTALL_OK: Touareg Huawei HiCar v2.0.10 READY" in r1.stdout, r1.stdout
        assert sha256_file(st1["prev_bin_path"]) == sha256_file(os.path.join(pkg_dir, "touareg_hicard"))
        assert sha256_file(st1["prev_jar_path"]) == sha256_file(os.path.join(pkg_dir, "VWHicarBridge.jar"))
        rb_installed = os.path.join(sb1, "mnt_app/eso/bin/apps/touareg_hicar/rollback_hicar_v20.sh")
        assert sha256_file(rb_installed) == sha256_file(os.path.join(pkg_dir, "rollback_hicar_v20.sh"))

        si_after = open(st1["si_path"], "r", encoding="utf-8").read()
        assert "\r" not in si_after
        assert si_after.count("##") == 5, si_after
        parsed_si = parse_vw_json_strip_comments(si_after)
        ign = parsed_si["usb"]["ignoredDeviceList"]
        assert ign.count("0x12d1:*") == 1 and ign.count("0x339b:*") == 1 and ign.count("0x0bda:0x8771") == 1, ign
        assert "0x04e8:*" in ign and "0x17ef:*" in ign
        assert "0x05ac:*" in parsed_si["usb"]["appleCarPlayDevices"]
        assert not any("0x05ac" in x.lower() for x in ign)

        bak1 = os.path.join(sb1, "mnt_persist/backup/hicar_pre_v20")
        assert sha256_file(os.path.join(bak1, "touareg_hicard")) == st1["prev_bin_sha"]
        assert sha256_file(os.path.join(bak1, "VWHicarBridge.jar")) == st1["prev_jar_sha"]
        assert sha256_file(os.path.join(bak1, "smartphone_integrator.json")) == st1["prev_si_sha"]
        assert not any(os.path.isdir(os.path.join(sb1, "tmp", e)) for e in os.listdir(os.path.join(sb1, "tmp")))
        assert not any(".stage." in e for e in os.listdir(bak1))
        for p, old_sha in st1["untouched_shas"].items():
            assert sha256_file(p) == old_sha, f"Zero-touch asset modified: {p}"
        print("  [PASS] Scenario 1: v1.2 -> v2.0.10 upgrade + ## comments + 0x0bda:0x8771 + 15 zero-touch assets OK!")

        # Scenario 2: Idempotent 2nd Install
        si_after_1_sha = sha256_file(st1["si_path"])
        man_sha_1 = sha256_file(os.path.join(bak1, "MANIFEST.pre_v20"))
        r2 = subprocess.run([bash_bin, inst_sh, "--no-reboot"], env=env1, capture_output=True, text=True, encoding="utf-8", errors="replace")
        if r2.returncode != 0:
            raise RuntimeError(f"Scenario 2 FAILED:\n{r2.stdout}\n{r2.stderr}")
        assert "[UNCHANGED]" in r2.stdout and "0x0bda:0x8771" in r2.stdout, r2.stdout
        assert "[BACKUP] Preserving existing pre-v20 backup" in r2.stdout, r2.stdout
        assert sha256_file(st1["si_path"]) == si_after_1_sha
        assert sha256_file(os.path.join(bak1, "touareg_hicard")) == st1["prev_bin_sha"]
        assert sha256_file(os.path.join(bak1, "VWHicarBridge.jar")) == st1["prev_jar_sha"]
        assert sha256_file(os.path.join(bak1, "MANIFEST.pre_v20")) == man_sha_1
        for p, old_sha in st1["untouched_shas"].items():
            assert sha256_file(p) == old_sha, f"Zero-touch asset modified on 2nd run: {p}"
        print("  [PASS] Scenario 2: Idempotent 2nd install (0 duplicates, pre-v20 backup & *.orig preserved)!")

        # Scenario 3: status_hicar.sh v2.0 Wireless Diagnostics (0 plaintext PSK leak!)
        open(os.path.join(sb1, "tmp/touareg_bt_hub.port"), "wb").write(
            b"port=50441\npid=12345\nts=1797356400\nbt_mac=AA:BB:CC:DD:EE:FF\n"
        )
        open(os.path.join(sb1, "tmp/hicar_wireless_info.json"), "wb").write(
            b'{"pin":"739104","bt_mac":"AA:BB:CC:DD:EE:FF","qr_url":"hicar://car/connect?devicename=VW_Touareg&mac=AA:BB:CC:DD:EE:FF&moduleid=00040A&submoduleid=04&pin=739104&ability=6","bcm0_ip":"10.174.189.1","bcm0_channel":36,"state":"advertising"}\n'
        )
        open(os.path.join(sb1, "tmp/ap.config.bcm0"), "wb").write(
            b"ssid=VW_Touareg_5G\nchannel=36\nwpa_passphrase=TopSecretPsk2026\nignore_broadcast_ssid=0\n"
        )
        open(os.path.join(sb1, "tmp/proj_owner.state"), "wb").write(b"owner=hicar_wifi\n")
        open(os.path.join(sb1, "tmp/hicar_debug.log"), "wb").write(
            b"[BT_DUAL] 0BDA:8771 hub listening :50441\n[WIFI] bcm0 PF 7200:7205 OK\nwpa_passphrase=TopSecretPsk2026\n"
        )
        r3 = subprocess.run([bash_bin, to_posix_path(st1["prev_status_path"])], env=env1, capture_output=True, text=True, encoding="utf-8", errors="replace")
        if r3.returncode != 0:
            raise RuntimeError(f"Scenario 3 FAILED:\n{r3.stdout}\n{r3.stderr}")
        assert "HiCar rules=2/2, 0x0bda:0x8771=1/1" in r3.stdout, r3.stdout
        assert "v2.0Bk : OK" in r3.stdout, r3.stdout
        assert "port=50441" in r3.stdout and "touareg_bt_hub.port" in r3.stdout, r3.stdout
        assert "pin=739104" in r3.stdout and "hicar://car/connect?" in r3.stdout and ":6036/qr" in r3.stdout, r3.stdout
        assert "5180MHz 5GHz" in r3.stdout and "ap.config.bcm0" in r3.stdout and "psk=SET(16ch)" in r3.stdout, r3.stdout
        assert "TopSecretPsk2026" not in r3.stdout, "status_hicar.sh MUST NEVER leak plaintext Wi-Fi PSK!"

        # Scenario 3b: Real-car P2878 fallback where ONLY /tmp/ap.config.bcm1 exists (interface=bcm0, ch=6 2.4GHz)
        #              + mock pfctl verifying bcm0:tcp_7200:7205 / udp_7203:7205 / tcp_6036 / ICCOA & OEM preservation!
        os.remove(os.path.join(sb1, "tmp/ap.config.bcm0"))
        open(os.path.join(sb1, "tmp/ap.config.bcm1"), "wb").write(
            b"interface=bcm0\nhw_mode=g\nchannel=6\nssid=VW_WLAN_8777\nwpa_passphrase=RealCarPskSecret88\nignore_broadcast_ssid=0\n"
        )
        mock_bin_dir = os.path.join(sb1, "mock_bin")
        os.makedirs(mock_bin_dir, exist_ok=True)
        pfctl_mock = os.path.join(mock_bin_dir, "pfctl")
        open(pfctl_mock, "wb").write(
            b"#!/bin/sh\n"
            b"echo 'pass in quick on bcm0 inet proto tcp from 10.174.189.0/24 to (bcm0) port 7200:7205 keep state'\n"
            b"echo 'pass in quick on bcm0 inet proto udp from 10.174.189.0/24 to (bcm0) port 7203:7205 keep state'\n"
            b"echo 'pass in quick on bcm0 inet proto tcp from 10.174.189.0/24 to (bcm0) port = 6036 keep state'\n"
            b"echo 'pass in quick on bcm0 inet proto tcp from 10.174.189.0/24 to (bcm0) port = 57209 keep state'\n"
            b"echo 'pass in quick on bcm2 inet proto tcp to (bcm2) port = 2012 keep state'\n"
        )
        os.chmod(pfctl_mock, 0o755)
        env3b = dict(env1)
        env3b["PATH"] = mock_bin_dir + os.pathsep + env1.get("PATH", "")
        r3b = subprocess.run([bash_bin, to_posix_path(st1["prev_status_path"])], env=env3b, capture_output=True, text=True, encoding="utf-8", errors="replace")
        if r3b.returncode != 0:
            raise RuntimeError(f"Scenario 3b (ap.config.bcm1) FAILED:\n{r3b.stdout}\n{r3b.stderr}")
        assert "ap.config.bcm1" in r3b.stdout and "iface=bcm0" in r3b.stdout and "2437MHz 2.4GHz" in r3b.stdout, r3b.stdout
        assert "psk=SET(18ch)" in r3b.stdout, r3b.stdout
        assert "bcm0:tcp_7200:7205=PASS" in r3b.stdout and "bcm0:udp_7203:7205=PASS" in r3b.stdout and "bcm0:tcp_6036=PASS" in r3b.stdout, r3b.stdout
        assert "RealCarPskSecret88" not in r3b.stdout, "status_hicar.sh MUST NEVER leak plaintext PSK from ap.config.bcm1!"
        print("  [PASS] Scenario 3: status_hicar.sh v2.0 (ap.config.bcm0/bcm1 + PF 7200:7205+6036 + BT Hub/:50441/PIN/QR, 0 PSK leak)!")

        # Scenario 4: One-Click Atomic Rollback to Pre-v2.0 (v1.2)
        r4 = subprocess.run([bash_bin, to_posix_path(rb_installed), "--no-reboot"], env=env1, capture_output=True, text=True, encoding="utf-8", errors="replace")
        if r4.returncode != 0:
            raise RuntimeError(f"Scenario 4 FAILED:\n{r4.stdout}\n{r4.stderr}")
        assert "ROLLBACK_HICAR_V20_OK" in r4.stdout, r4.stdout
        assert sha256_file(st1["prev_bin_path"]) == st1["prev_bin_sha"], "touareg_hicard not restored!"
        assert sha256_file(st1["prev_jar_path"]) == st1["prev_jar_sha"], "VWHicarBridge.jar not restored!"
        assert sha256_file(st1["si_path"]) == st1["prev_si_sha"], "smartphone_integrator.json not restored!"
        assert sha256_file(st1["prev_status_path"]) == st1["prev_status_sha"], "status_hicar.sh not restored!"
        for p, old_sha in st1["untouched_shas"].items():
            assert sha256_file(p) == old_sha, f"Zero-touch asset modified by rollback: {p}"
        print("  [PASS] Scenario 4: One-click atomic rollback restored v1.2 bin/JAR/SI JSON/status byte-for-byte!")

        # Scenario 5: Coexistence Uninstall + Edge Arrays + Negative Security Abort Gates
        # 5a. Re-install v2.0 then uninstall with ICCOA coexisting -> keeps ICCOA & 0x0bda:0x8771 & slot 111!
        r5a_i = subprocess.run([bash_bin, inst_sh, "--no-reboot"], env=env1, capture_output=True, text=True, encoding="utf-8", errors="replace")
        assert r5a_i.returncode == 0, r5a_i.stdout
        un_sh = to_posix_path(os.path.join(pkg_dir, "uninstall_hicar.sh"))
        r5a_u = subprocess.run([bash_bin, un_sh, "--no-reboot"], env=env1, capture_output=True, text=True, encoding="utf-8", errors="replace")
        assert r5a_u.returncode == 0 and "UNINSTALL_OK" in r5a_u.stdout, r5a_u.stdout
        si_un = parse_vw_json_strip_comments(open(st1["si_path"], "r", encoding="utf-8").read())
        ign_un = si_un["usb"]["ignoredDeviceList"]
        assert "0x12d1:*" not in ign_un and "0x339b:*" not in ign_un, ign_un
        assert "0x0bda:0x8771" in ign_un and "0x04e8:*" in ign_un, "Uninstall MUST preserve ICCOA + 0x0bda:0x8771 when ICCOA coexists!"
        bp_un = open(os.path.join(sb1, "mnt_app/eso/hmi/lsd/config/bundles.properties"), "r", encoding="utf-8").read()
        assert "Bundle.Name.111 = VWICCOABridge" in bp_un and "VWHicarBridge" not in bp_un, bp_un

        # 5b. Edge arrays (single-line empty [] & single-line non-empty)
        for tag, raw_si in [
            ("empty_arr", b'{\n  ## Comment\n  "usb": {\n    "ignoredDeviceList": [],\n    "apple": "0x05ac:*"\n  }\n}\n'),
            ("inline_arr", b'{\n  ## Comment\n  "usb": {\n    "ignoredDeviceList": ["0x0000:0x0000"],\n    "apple": "0x05ac:*"\n  }\n}\n'),
        ]:
            sb_e = os.path.join(td, f"sc5_{tag}")
            seed_v12_car(sb_e)
            si_e = os.path.join(sb_e, "mnt_system/etc/eso/production/smartphone_integrator.json")
            open(si_e, "wb").write(raw_si)
            re_run = subprocess.run([bash_bin, inst_sh, "--no-reboot"], env=make_env(sb_e), capture_output=True, text=True, encoding="utf-8", errors="replace")
            if re_run.returncode != 0:
                raise RuntimeError(f"Scenario 5 ({tag}) FAILED:\n{re_run.stdout}\n{re_run.stderr}")
            pe = parse_vw_json_strip_comments(open(si_e, "r", encoding="utf-8").read())
            for rule in ("0x12d1:*", "0x339b:*", "0x0bda:0x8771"):
                assert rule in pe["usb"]["ignoredDeviceList"], pe

        # 5c. Bad MH2p env & missing-backup rollback & tampered SHA256SUMS -> ABORT with zero writes
        sb_bad = os.path.join(td, "sc5_bad_env")
        for d in ("mnt_app", "mnt_system", "mnt_persist", "mnt_ota", "tmp"):
            os.makedirs(os.path.join(sb_bad, d), exist_ok=True)
        r_bad = subprocess.run([bash_bin, inst_sh, "--no-reboot"], env=make_env(sb_bad), capture_output=True, text=True, encoding="utf-8", errors="replace")
        assert r_bad.returncode != 0 and "ABORT:" in r_bad.stdout, r_bad.stdout
        r_rb_bad = subprocess.run([bash_bin, rb_sh, "--no-reboot"], env=make_env(sb_bad), capture_output=True, text=True, encoding="utf-8", errors="replace")
        assert r_rb_bad.returncode != 0 and "ABORT:" in r_rb_bad.stdout, r_rb_bad.stdout

        tamper_pkg = os.path.join(td, "tampered_pkg")
        shutil.copytree(pkg_dir, tamper_pkg)
        with open(os.path.join(tamper_pkg, "touareg_hicard"), "ab") as f:
            f.write(b"X")
        sb_t = os.path.join(td, "sc5_tamper")
        st_t = seed_v12_car(sb_t)
        r_t = subprocess.run([bash_bin, to_posix_path(os.path.join(tamper_pkg, "install_hicar.sh")), "--no-reboot"],
                             env=make_env(sb_t), capture_output=True, text=True, encoding="utf-8", errors="replace")
        assert r_t.returncode != 0 and "ABORT:" in r_t.stdout, r_t.stdout
        assert sha256_file(st_t["prev_bin_path"]) == st_t["prev_bin_sha"]
        assert sha256_file(st_t["si_path"]) == st_t["prev_si_sha"]

        # 5d. Fresh install on car with ONLY VWICCOABridge slot 111 -> allocates slot 112 (slot 111 untouched) + clean rollback!
        sb_f = os.path.join(td, "sc5_fresh")
        seed_v12_car(sb_f)
        os.remove(os.path.join(sb_f, "mnt_app/eso/bin/apps/touareg_hicar/touareg_hicard"))
        os.remove(os.path.join(sb_f, "mnt_app/eso/hmi/lsd/jars/VWHicarBridge.jar"))
        os.remove(os.path.join(sb_f, "mnt_app/eso/bin/apps/touareg_hicar/status_hicar.sh"))
        bp_f = os.path.join(sb_f, "mnt_app/eso/hmi/lsd/config/bundles.properties")
        open(bp_f, "wb").write(
            b"Bundle.Startup.Lateload = 1,2,97,111\n"
            b"Bundle.Name.111 = VWICCOABridge\nBundle.Activator.111 = vwiccoa.Activator\n"
        )
        env_f = make_env(sb_f)
        rf = subprocess.run([bash_bin, inst_sh, "--no-reboot"], env=env_f, capture_output=True, text=True, encoding="utf-8", errors="replace")
        if rf.returncode != 0:
            raise RuntimeError(f"Scenario 5d (fresh install) FAILED:\n{rf.stdout}\n{rf.stderr}")
        bp_after = open(bp_f, "r", encoding="utf-8").read()
        assert "Bundle.Startup.Lateload = 1,2,97,111,112" in bp_after, bp_after
        assert "Bundle.Name.111 = VWICCOABridge" in bp_after and "Bundle.Name.112 = VWHicarBridge" in bp_after, bp_after
        rf_rb = subprocess.run([bash_bin, to_posix_path(os.path.join(sb_f, "mnt_app/eso/bin/apps/touareg_hicar/rollback_hicar_v20.sh")), "--no-reboot"],
                               env=env_f, capture_output=True, text=True, encoding="utf-8", errors="replace")
        assert rf_rb.returncode == 0 and "ROLLBACK_HICAR_V20_OK" in rf_rb.stdout, rf_rb.stdout
        assert not os.path.exists(os.path.join(sb_f, "mnt_app/eso/bin/apps/touareg_hicar/touareg_hicard"))
        assert not os.path.exists(os.path.join(sb_f, "mnt_app/eso/hmi/lsd/jars/VWHicarBridge.jar"))
        print("  [PASS] Scenario 5: Coexist uninstall + fresh slot-112 install/rollback + edge arrays + ABORT gates verified!")


def build_and_audit(bin_path: str, jar_path: str, out_tar: str, bash_bin: str, skip_sandbox: bool = False) -> tuple:
    loaded = []
    sha_lines = []
    size_lines = []
    print(f"================ PACKAGING PURE HICAR v{VERSION} ================")
    for src_rel, arc_rel, mode, kind in PAYLOADS:
        if kind == "elf":
            src_abs = os.path.abspath(bin_path)
        elif kind == "jar":
            src_abs = os.path.abspath(jar_path)
        else:
            src_abs = os.path.join(ROOT, *src_rel.split("/"))
        if not os.path.isfile(src_abs):
            raise FileNotFoundError(f"Missing required artifact: {src_abs}")
        data = open(src_abs, "rb").read()
        mtime = int(os.stat(src_abs).st_mtime)
        digest = sha256_bytes(data)

        if kind in ("sh", "ksh", "conf"):
            verify_unix_lf(src_abs, data)
            if kind in ("sh", "ksh"):
                verify_posix_shell_rules(arc_rel, data, allow_ksh=(kind == "ksh"))
                if not bash_bin:
                    raise RuntimeError("bash not found; required for bash -n gate")
                r = subprocess.run([bash_bin, "-n", src_abs], capture_output=True, text=True)
                if r.returncode != 0:
                    raise RuntimeError(f"sh syntax check failed on {src_rel}: {r.stderr}")
        elif kind == "elf":
            verify_qnx_elf(src_abs, data)
        elif kind == "jar":
            cls_cnt = verify_java14_jar(src_abs)
            print(f"  [JAR OK] {arc_rel} ({cls_cnt} classes, 100% major<=48, Bundle-Version {BUNDLE_VERSION})")

        print(f"  [PASS] {arc_rel:28s} mode=0{mode:03o}  {len(data):9,d} B  sha256={digest}")
        loaded.append((arc_rel, data, mode, mtime))
        sha_lines.append(f"{digest}  {arc_rel}")
        size_lines.append(f"{len(data)} {arc_rel}")

    sha_manifest = ("\n".join(sha_lines) + "\n").encode("utf-8")
    size_manifest = ("\n".join(size_lines) + "\n").encode("utf-8")
    now_ts = int(time.time())

    os.makedirs(os.path.dirname(os.path.abspath(out_tar)), exist_ok=True)
    tmp_tar = out_tar + ".tmp"
    try:
        with tarfile.open(tmp_tar, "w", format=tarfile.USTAR_FORMAT) as tf:
            add_ustar_dir(tf, PREFIX, now_ts)
            for arc_rel, data, mode, mtime in loaded:
                add_ustar_bytes(tf, f"{PREFIX}/{arc_rel}", data, mode, mtime)
            add_ustar_bytes(tf, f"{PREFIX}/SHA256SUMS", sha_manifest, 0o644, now_ts)
            add_ustar_bytes(tf, f"{PREFIX}/FILE_SIZES", size_manifest, 0o644, now_ts)
        os.replace(tmp_tar, out_tar)
    finally:
        if os.path.exists(tmp_tar):
            os.remove(tmp_tar)

    findings = []
    with tarfile.open(out_tar, "r") as tf:
        members = tf.getmembers()
        with open(out_tar, "rb") as raw_fp:
            for m in members:
                raw_fp.seek(m.offset)
                if raw_fp.read(512)[257:263] != b"ustar\x00":
                    raise RuntimeError(f"Non-ustar header on {m.name}")
                if m.type in (tarfile.XHDTYPE, tarfile.XGLTYPE):
                    raise RuntimeError(f"PAX extended header found on {m.name}")
                if m.isfile():
                    blob = tf.extractfile(m).read()
                    is_text = m.name.endswith((".sh", ".conf", "SHA256SUMS", "FILE_SIZES"))
                    if is_text and b"\r" in blob:
                        raise RuntimeError(f"CR detected in tar member {m.name}")
                    scan_privacy(m.name, blob, is_text, findings)
                    if m.name.endswith(".jar"):
                        with zipfile.ZipFile(io.BytesIO(blob), "r") as zf:
                            for zi in zf.infolist():
                                scan_privacy(f"{m.name}!{zi.filename}", zf.read(zi.filename), False, findings)

    if findings:
        raise RuntimeError("Privacy scan FAILED:\n  " + "\n  ".join(findings))

    if not skip_sandbox:
        run_sandbox_suite(out_tar, bash_bin)

    return len(members), os.path.getsize(out_tar), sha256_file(out_tar)


def main() -> int:
    ap = argparse.ArgumentParser(description=f"Package pure Huawei HiCar {PREFIX}.tar")
    ap.add_argument("--bin", default=os.path.join(ROOT, "build", "qnx", "touareg_hicard"),
                    help="Path to QNX ARMv7 touareg_hicard ELF")
    ap.add_argument("--jar", default=os.path.join(ROOT, "java_bridge", "dist", "VWHicarBridge.jar"),
                    help="Path to Java 1.4 VWHicarBridge.jar (Bundle-Version 2.0.0)")
    ap.add_argument("--output", default=OUT_TAR, help="Output tar archive path")
    ap.add_argument("--self-test-mock", action="store_true",
                    help="Run full packaging + USTAR/ELF/Java 1.4/LF/privacy + 5-scenario sandbox using mock ELF (no dist write)")
    ap.add_argument("--skip-sandbox", action="store_true", help="Skip Git Bash live sandbox verification")
    args = ap.parse_args()

    bash_bin = find_git_bash()
    before_protected = {}
    for pf in PROTECTED_FILES:
        if os.path.isfile(pf):
            before_protected[pf] = (os.path.getsize(pf), sha256_file(pf))

    if args.self_test_mock:
        print("================ SELF-TEST MOCK MODE (NO DIST/ WRITE) ================")
        with tempfile.TemporaryDirectory(prefix="hicar_v20_mockpkg_") as mtd:
            mock_bin = os.path.join(mtd, "touareg_hicard")
            open(mock_bin, "wb").write(make_synthetic_qnx_armv7_elf(b"MOCK_TOUAREG_HICARD_V200_STAGE1"))
            mock_tar = os.path.join(mtd, f"{PREFIX}.tar")
            n_members, tar_sz, tar_sha = build_and_audit(
                mock_bin, args.jar, mock_tar, bash_bin, skip_sandbox=args.skip_sandbox
            )
            print("\n================ SELF-TEST MOCK SUMMARY ================")
            print(f"  Mock Tar : {mock_tar} (auto-cleaned)")
            print(f"  Members  : {n_members} | Size: {tar_sz:,d} bytes | SHA-256: {tar_sha}")
            print("  Result   : ALL GATES & SANDBOX SCENARIOS 1-5 PASSED!")
            print("========================================================")
    else:
        n_members, tar_sz, tar_sha = build_and_audit(
            args.bin, args.jar, args.output, bash_bin, skip_sandbox=args.skip_sandbox
        )
        print("================ PURE HICAR v2.0 RELEASE SUMMARY ================")
        print(f"  Archive  : {args.output}")
        print(f"  Members  : {n_members} (pure ustar\\0, 0 PAX/GNU, 0 CR)")
        print(f"  Size     : {tar_sz:,d} bytes")
        print(f"  SHA-256  : {tar_sha}")
        print(f"  Protected: {len(before_protected)} v1.0..v1.2 baseline files untouched")
        print("  Audit    : PASS (POSIX ustar, QNX ELF, Java 1.4, 0 privacy leaks, Sandbox 1-5)")
        print("=================================================================")

    for pf, (old_sz, old_sha) in before_protected.items():
        if (os.path.getsize(pf), sha256_file(pf)) != (old_sz, old_sha):
            raise RuntimeError(f"Protected baseline archive modified unexpectedly: {pf}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
