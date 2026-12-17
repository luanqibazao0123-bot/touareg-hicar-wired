#!/usr/bin/env python3
"""
Build & cryptographically audit standalone stock-car single-USB ModKit flash packages
for VW Touareg CR7 (MH2p / QNX 6.6) Huawei HiCar v2.0.0:
  1. dist/touareg_hicar_usb_v2.0.zip           (One-USB Install / Upgrade package)
  2. dist/touareg_hicar_uninstall_usb_v2.0.zip (One-USB Lossless Uninstall package)

Bundles unmodified upstream LawPaul/MH2p_SD_ModKit (CC BY-NC-SA 4.0) Data/ + Meta/
alongside pure Huawei HiCar v2.0 dual-mode payloads (including rollback_hicar_v20.sh)
with strict SWDL 15-file SHA-1, Unix LF, POSIX lint, QNX ELF ABI, Java 1.4 bytecode,
shell syntax, and privacy verification gates.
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
import tempfile
import zipfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DIST_DIR = os.path.join(ROOT, "dist")
VERSION = "2.0"
BUNDLE_VERSION = "2.0.0"
BUNDLE_SYMBOLIC_NAME = "vwhicar.VWHicarBridge"
MOD_DIR_NAME = "VW_HiCar"

OUT_INSTALL_ZIP = os.path.join(DIST_DIR, f"touareg_hicar_usb_v{VERSION}.zip")
OUT_UNINSTALL_ZIP = os.path.join(DIST_DIR, f"touareg_hicar_uninstall_usb_v{VERSION}.zip")
DEFAULT_MODKIT_ZIP = os.path.join(DIST_DIR, "touareg_hicar_usb_v1.2.zip")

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


def sha1_bytes(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_unix_lf(label: str, data: bytes) -> None:
    if not data:
        raise RuntimeError(f"Empty text file: {label}")
    if b"\r" in data:
        raise RuntimeError(f"CR (0x0d) detected in {label}; QNX/ModKit scripts & manifests must be pure Unix LF")


def verify_posix_shell_rules(label: str, data: bytes) -> None:
    text = data.decode("utf-8")
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for rx, reason in FORBIDDEN_SH_PATTERNS:
            if rx.search(raw_line):
                raise RuntimeError(f"{label}:{lineno}: {reason} -> {raw_line.strip()!r}")


def verify_qnx_elf(label: str, data: bytes) -> None:
    if len(data) < 52 or data[:4] != b"\x7fELF":
        raise RuntimeError(f"Not a valid ELF binary: {label}")
    if data[4] != 1 or data[5] != 1:
        raise RuntimeError(f"Expected ELF32 LE: {label}")
    e_machine = struct.unpack_from("<H", data, 18)[0]
    e_phoff = struct.unpack_from("<I", data, 28)[0]
    e_flags = struct.unpack_from("<I", data, 36)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 42)
    if e_machine != 40 or e_flags != 0x05000200:
        raise RuntimeError(f"{label}: bad ARM/QNX flags (machine={e_machine}, flags=0x{e_flags:08x})")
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
                d_tag, _ = struct.unpack_from("<II", data, pos)
                pos += 8
                if d_tag == 0:
                    break
                if d_tag == 4:
                    has_dt_hash = True
    if interp != "/usr/lib/ldqnx.so.2" or not has_dt_hash:
        raise RuntimeError(f"{label}: invalid QNX dynamic headers (interp={interp!r}, dt_hash={has_dt_hash})")


def make_synthetic_qnx_armv7_elf(tag: bytes = b"MOCK_TOUAREG_HICARD_USB_V200") -> bytes:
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


def verify_java14_jar(label: str, data: bytes) -> int:
    cls_count = 0
    saw_ver = False
    saw_sym = False
    with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
        for info in zf.infolist():
            if "osgi" in info.filename.lower() or "test" in info.filename.lower():
                raise RuntimeError(f"{label}: unexpected JAR entry {info.filename}")
            if info.filename == "META-INF/MANIFEST.MF":
                mf = zf.read(info.filename).decode("utf-8", "replace")
                if f"Bundle-Version: {BUNDLE_VERSION}" in mf:
                    saw_ver = True
                if f"Bundle-SymbolicName: {BUNDLE_SYMBOLIC_NAME}" in mf:
                    saw_sym = True
            if info.filename.endswith(".class"):
                raw = zf.read(info.filename)
                if len(raw) < 8 or raw[:4] != b"\xca\xfe\xba\xbe":
                    raise RuntimeError(f"{label}: invalid class magic in {info.filename}")
                _minor, major = struct.unpack_from(">HH", raw, 4)
                if major > 48:
                    raise RuntimeError(f"{label}: {info.filename} major={major} (> 48)")
                cls_count += 1
    if cls_count < 1 or not saw_ver or not saw_sym:
        raise RuntimeError(
            f"{label}: invalid JAR (classes={cls_count}, ver_ok={saw_ver}, sym_ok={saw_sym})"
        )
    return cls_count


def _verify_modkit_dict(files: dict[str, bytes]) -> None:
    if len(files) != 15:
        raise RuntimeError(f"Expected 15 Data/+Meta/ files in MH2p_SD_ModKit, found {len(files)}")

    el_inst_key = "Data/ExceptionList.fec_2017327-0730/0/installer.txt"
    el_inst = json.loads(files[el_inst_key].decode("utf-8"))
    for op in el_inst["Operations"]:
        for entry in op["Files"]:
            k = f"Data/ExceptionList.fec_2017327-0730/0/{entry['Source']}"
            raw = files[k]
            if len(raw) != entry["FileSize"] or sha1_bytes(raw) != entry["CheckSum"][0]:
                raise RuntimeError(
                    f"SWDL SHA-1/size mismatch on {k}: got ({len(raw)}, {sha1_bytes(raw)}) "
                    f"want ({entry['FileSize']}, {entry['CheckSum'][0]})"
                )

    ps_inst_key = "Data/MMX2P_POSTSCRIPT.script_2021623-0210/0/installer.txt"
    ps_inst = json.loads(files[ps_inst_key].decode("utf-8"))
    for sc in ps_inst["Scripts"]:
        k = f"Data/MMX2P_POSTSCRIPT.script_2021623-0210/0/{sc['Path']}"
        raw = files[k]
        if len(raw) != sc["Length"] or sha1_bytes(raw) != sc["CheckSum"][0]:
            raise RuntimeError(
                f"SWDL script SHA-1/size mismatch on {k}: got ({len(raw)}, {sha1_bytes(raw)}) "
                f"want ({sc['Length']}, {sc['CheckSum'][0]})"
            )

    sig_key = "Meta/auto.mnf_cks_S.sig"
    if sig_key not in files or len(files[sig_key]) < 500 or b"[ECU-Signature]" not in files[sig_key]:
        raise RuntimeError(f"Invalid or missing SWDL signature {sig_key}")
    verify_unix_lf(f"MH2p_SD_ModKit/{sig_key}", files[sig_key])


def load_and_verify_modkit(modkit_dir: str) -> tuple[dict[str, bytes], bytes]:
    """Load unmodified Data/ + Meta/ + LICENSE.md from LawPaul/MH2p_SD_ModKit and verify every signed SHA-1."""
    files: dict[str, bytes] = {}
    for top in ("Data", "Meta"):
        base = os.path.join(modkit_dir, top)
        if not os.path.isdir(base):
            raise FileNotFoundError(f"Missing {top}/ inside MH2p_SD_ModKit dir: {modkit_dir}")
        for r, _, fns in os.walk(base):
            for fn in sorted(fns):
                full = os.path.join(r, fn)
                rel = os.path.relpath(full, modkit_dir).replace("\\", "/")
                raw = open(full, "rb").read()
                if rel.endswith((".sh", ".txt", ".mnf", ".cks")):
                    verify_unix_lf(f"MH2p_SD_ModKit/{rel}", raw)
                files[rel] = raw

    _verify_modkit_dict(files)
    mk_lic_path = os.path.join(modkit_dir, "LICENSE.md")
    if not os.path.isfile(mk_lic_path):
        raise FileNotFoundError(f"Missing LICENSE.md in {modkit_dir}")
    return files, open(mk_lic_path, "rb").read()


def load_and_verify_modkit_from_zip(zip_path: str) -> tuple[dict[str, bytes], bytes]:
    """Load unmodified signed Data/ + Meta/ + LICENSE_MH2P_SD_MODKIT.md from an existing audited USB ZIP."""
    if not os.path.isfile(zip_path):
        raise FileNotFoundError(f"ModKit source ZIP not found: {zip_path}")
    files: dict[str, bytes] = {}
    mk_lic = None
    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist():
            fn = info.filename
            if fn.endswith("/"):
                continue
            if fn.startswith(("Data/", "Meta/")):
                raw = zf.read(fn)
                if fn.endswith((".sh", ".txt", ".mnf", ".cks")):
                    verify_unix_lf(f"{os.path.basename(zip_path)}!{fn}", raw)
                files[fn] = raw
            elif fn in ("LICENSE_MH2P_SD_MODKIT.md", "LICENSE.md"):
                mk_lic = zf.read(fn)
    _verify_modkit_dict(files)
    if mk_lic is None:
        raise RuntimeError(f"Missing LICENSE_MH2P_SD_MODKIT.md inside {zip_path}")
    return files, mk_lic


def write_zip_entry(zf: zipfile.ZipFile, arcname: str, data: bytes, is_exec: bool = False) -> None:
    zi = zipfile.ZipInfo(arcname)
    zi.date_time = (2026, 12, 15, 0, 0, 0)
    zi.compress_type = zipfile.ZIP_DEFLATED
    mode = 0o100755 if is_exec else 0o100644
    zi.external_attr = (mode & 0xFFFF) << 16
    zf.writestr(zi, data)


def scan_privacy(label: str, blob: bytes, check_mac: bool, findings: list) -> None:
    for rx, desc in FORBIDDEN_PRIVACY_PATTERNS:
        hit = rx.search(blob)
        if hit:
            findings.append(f"{label}: {desc} ({hit.group(0)!r})")
    if check_mac:
        for mm in MAC_RE.finditer(blob):
            if mm.group(1) not in BENIGN_MACS:
                findings.append(f"{label}: potential MAC {mm.group(1)!r}")


def audit_zip(zip_path: str, expected_modkit: dict[str, bytes]) -> str:
    findings = []
    with zipfile.ZipFile(zip_path, "r") as zf:
        names = set(zf.namelist())
        for k, want in expected_modkit.items():
            if k not in names:
                raise RuntimeError(f"{zip_path}: missing signed ModKit file {k}")
            got = zf.read(k)
            if got != want:
                raise RuntimeError(f"{zip_path}: byte mismatch on signed ModKit file {k}")
        for info in zf.infolist():
            fn = info.filename
            if "__MACOSX" in fn or fn.endswith(".DS_Store") or "/._" in fn or fn.startswith("._"):
                raise RuntimeError(f"{zip_path}: forbidden macOS metadata file {fn}")
            if fn.endswith("/"):
                continue
            blob = zf.read(fn)
            if fn.endswith((".sh", ".conf", ".mnf", ".cks")) or fn.endswith("installer.txt"):
                verify_unix_lf(f"{os.path.basename(zip_path)}!{fn}", blob)
            if fn.startswith("Mods/") or fn.endswith((".txt", ".md")):
                is_text = fn.endswith((".sh", ".conf", ".txt", ".md"))
                scan_privacy(f"{os.path.basename(zip_path)}!{fn}", blob, is_text, findings)
                if fn.endswith(".jar"):
                    with zipfile.ZipFile(io.BytesIO(blob), "r") as jf:
                        for ji in jf.infolist():
                            scan_privacy(f"{fn}!{ji.filename}", jf.read(ji.filename), False, findings)
    if findings:
        raise RuntimeError(f"Privacy audit FAILED on {zip_path}:\n  " + "\n  ".join(findings))
    return sha256_bytes(open(zip_path, "rb").read())


def build_usb_packages(
    modkit_files: dict[str, bytes],
    modkit_license: bytes,
    bin_bytes: bytes,
    bin_label: str,
    jar_path: str,
    out_install_zip: str,
    out_uninstall_zip: str,
    license_arg: str | None,
) -> tuple[str, str]:
    bash_bin = None
    for cand in (r"C:\Program Files\Git\bin\bash.exe", "/bin/sh"):
        if os.path.isfile(cand):
            bash_bin = cand
            break
    if not bash_bin:
        bash_bin = shutil.which("bash")

    sh_paths = {
        "update_install.sh":         os.path.join(ROOT, "deploy", "modkit_usb", "update_install.sh"),
        "update_uninstall.sh":       os.path.join(ROOT, "deploy", "modkit_usb", "update_uninstall.sh"),
        "install_hicar.sh":          os.path.join(ROOT, "deploy", "install_hicar.sh"),
        "rollback_hicar_v20.sh":     os.path.join(ROOT, "deploy", "rollback_hicar_v20.sh"),
        "uninstall_hicar.sh":        os.path.join(ROOT, "deploy", "uninstall_hicar.sh"),
        "status_hicar.sh":           os.path.join(ROOT, "deploy", "status_hicar.sh"),
        "modkit_persist_install.sh": os.path.join(ROOT, "deploy", "modkit_persist_install.sh"),
    }
    sh_bytes: dict[str, bytes] = {}
    for name, path in sh_paths.items():
        raw = open(path, "rb").read()
        verify_unix_lf(path, raw)
        verify_posix_shell_rules(name, raw)
        if bash_bin:
            r = subprocess.run([bash_bin, "-n", path], capture_output=True, text=True)
            if r.returncode != 0:
                raise RuntimeError(f"Shell syntax check failed on {path}:\n{r.stderr}")
        sh_bytes[name] = raw
        print(f"  [PASS] {name:28s} {len(raw):9,d} B  LF+POSIX+syntax OK")

    conf_bytes = open(os.path.join(ROOT, "deploy", "cluster_map.conf"), "rb").read()
    verify_unix_lf("deploy/cluster_map.conf", conf_bytes)

    verify_qnx_elf(bin_label, bin_bytes)
    print(f"  [PASS] {'touareg_hicard':28s} {len(bin_bytes):9,d} B  QNX ARMv7 ELF OK")

    jar_bytes = open(jar_path, "rb").read()
    cls_cnt = verify_java14_jar(jar_path, jar_bytes)
    print(f"  [PASS] {'VWHicarBridge.jar':28s} {len(jar_bytes):9,d} B  Java 1.4 ({cls_cnt} classes, v{BUNDLE_VERSION}) OK")

    proj_license = None
    for cand in ([license_arg] if license_arg else []) + [
        os.path.join(ROOT, "LICENSE"),
        os.path.join(ROOT, "LICENSE.txt"),
    ]:
        if cand and os.path.isfile(cand):
            proj_license = open(cand, "rb").read()
            break

    readme_usb_raw = open(os.path.join(ROOT, "deploy", "modkit_usb", "README_USB_CN.txt"), "rb").read()
    readme_usb_win = b"\xef\xbb\xbf" + readme_usb_raw.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")

    logs_readme = (
        f"Flashing logs (_ModKit_Update.log and {MOD_DIR_NAME}.log) will be written here\n"
        "automatically by MH2p_SD_ModKit when you plug the USB drive into the Touareg head unit.\n"
    ).encode("utf-8")

    os.makedirs(os.path.dirname(os.path.abspath(out_install_zip)), exist_ok=True)
    with zipfile.ZipFile(out_install_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel, data in sorted(modkit_files.items()):
            write_zip_entry(zf, rel, data, is_exec=rel.endswith(".sh") or rel.endswith("/fecswap"))
        write_zip_entry(zf, "Logs/README.txt", logs_readme)
        write_zip_entry(zf, f"Mods/{MOD_DIR_NAME}/Update/install.sh", sh_bytes["update_install.sh"], is_exec=True)
        write_zip_entry(zf, f"Mods/{MOD_DIR_NAME}/Update/uninstall.sh", sh_bytes["update_uninstall.sh"], is_exec=True)
        write_zip_entry(zf, f"Mods/{MOD_DIR_NAME}/Update/payload/install_hicar.sh", sh_bytes["install_hicar.sh"], is_exec=True)
        write_zip_entry(zf, f"Mods/{MOD_DIR_NAME}/Update/payload/rollback_hicar_v20.sh", sh_bytes["rollback_hicar_v20.sh"], is_exec=True)
        write_zip_entry(zf, f"Mods/{MOD_DIR_NAME}/Update/payload/uninstall_hicar.sh", sh_bytes["uninstall_hicar.sh"], is_exec=True)
        write_zip_entry(zf, f"Mods/{MOD_DIR_NAME}/Update/payload/status_hicar.sh", sh_bytes["status_hicar.sh"], is_exec=True)
        write_zip_entry(zf, f"Mods/{MOD_DIR_NAME}/Update/payload/modkit_persist_install.sh", sh_bytes["modkit_persist_install.sh"], is_exec=True)
        write_zip_entry(zf, f"Mods/{MOD_DIR_NAME}/Update/payload/cluster_map.conf", conf_bytes)
        write_zip_entry(zf, f"Mods/{MOD_DIR_NAME}/Update/payload/touareg_hicard", bin_bytes, is_exec=True)
        write_zip_entry(zf, f"Mods/{MOD_DIR_NAME}/Update/payload/VWHicarBridge.jar", jar_bytes)
        write_zip_entry(zf, f"Mods/{MOD_DIR_NAME}/Persist/install.sh", sh_bytes["modkit_persist_install.sh"], is_exec=True)
        write_zip_entry(zf, "使用说明.txt", readme_usb_win)
        write_zip_entry(zf, "LICENSE_MH2P_SD_MODKIT.md", modkit_license)
        if proj_license is not None:
            write_zip_entry(zf, "LICENSE.txt", proj_license)

    uninstall_readme = (
        "========================================================================\n"
        f" 大众途锐 CR7（MH2p）华为 HiCar v{VERSION} 单 U 盘一键无损卸载包\n"
        "========================================================================\n\n"
        "使用方法：\n"
        "1. 准备容量 <= 32 GB 的 FAT32 U 盘，将本压缩包内所有文件直接解压至 U 盘第一层根目录\n"
        "   （确保第一层能直接看到 Data、Meta、Mods、Logs）。\n"
        "2. 启动车辆，将 U 盘插入前排中控下方或扶手箱的数据 USB 口。\n"
        "3. 等待约 10 秒车机自动进入刷机界面并完成卸载恢复，提示移除介质后拔出 U 盘即可完成卸载。\n\n"
        "说明：\n"
        "- 如车机同时安装了 ICCOA CarLink，卸载过程仅精准剔除华为/荣耀 USB 规则与 VWHicarBridge 槽位，\n"
        "  自动保留 0x0bda:0x8771 与全部 ICCOA 规则，绝不影响原厂 CarPlay 与无线 ICCOA CarLink。\n"
        "- 默认保留 /mnt/persist_new/vw_hicar 手机配对密钥（下次重装免重新配对）。\n"
        "- 如希望连同配对密钥一并彻底清除，请在 Mods/VW_HiCar/ 文件夹内新建一个名为 purge_keys.txt 的空文件再插车刷一次。\n"
    ).encode("utf-8")
    uninstall_readme_win = b"\xef\xbb\xbf" + uninstall_readme.replace(b"\n", b"\r\n")

    os.makedirs(os.path.dirname(os.path.abspath(out_uninstall_zip)), exist_ok=True)
    with zipfile.ZipFile(out_uninstall_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel, data in sorted(modkit_files.items()):
            write_zip_entry(zf, rel, data, is_exec=rel.endswith(".sh") or rel.endswith("/fecswap"))
        write_zip_entry(zf, "Logs/README.txt", logs_readme)
        write_zip_entry(zf, f"Mods/{MOD_DIR_NAME}/uninstall.txt", b"uninstall\n")
        write_zip_entry(zf, f"Mods/{MOD_DIR_NAME}/Update/uninstall.sh", sh_bytes["update_uninstall.sh"], is_exec=True)
        write_zip_entry(zf, f"Mods/{MOD_DIR_NAME}/Update/payload/uninstall_hicar.sh", sh_bytes["uninstall_hicar.sh"], is_exec=True)
        write_zip_entry(zf, "一键卸载说明.txt", uninstall_readme_win)
        write_zip_entry(zf, "LICENSE_MH2P_SD_MODKIT.md", modkit_license)
        if proj_license is not None:
            write_zip_entry(zf, "LICENSE.txt", proj_license)

    sha_inst = audit_zip(out_install_zip, modkit_files)
    sha_un = audit_zip(out_uninstall_zip, modkit_files)
    return sha_inst, sha_un


def main() -> int:
    ap = argparse.ArgumentParser(
        description=f"Build standalone single-USB ModKit packages for Touareg Huawei HiCar v{VERSION}"
    )
    ap.add_argument("--modkit-dir", default=None, help="Path to clean LF checkout of LawPaul/MH2p_SD_ModKit")
    ap.add_argument("--modkit-from-zip", default=DEFAULT_MODKIT_ZIP,
                    help="Fallback audited USB ZIP containing unmodified signed Data/ + Meta/")
    ap.add_argument("--bin", default=os.path.join(ROOT, "build", "qnx", "touareg_hicard"),
                    help="Path to QNX touareg_hicard ELF")
    ap.add_argument("--jar", default=os.path.join(ROOT, "java_bridge", "dist", "VWHicarBridge.jar"),
                    help="Path to Java 1.4 VWHicarBridge.jar (Bundle-Version 2.0.0)")
    ap.add_argument("--license", default=None, help="Optional project LICENSE file path")
    ap.add_argument("--self-test-mock", action="store_true",
                    help="Self-test entire USB ModKit pipeline & SWDL SHA-1/LF/POSIX/Java 1.4/privacy audit in temp dir (no dist write)")
    args = ap.parse_args()

    print(f"================ PACKAGING STANDALONE HICAR USB MODKIT v{VERSION} ================")
    if args.modkit_dir:
        modkit_files, modkit_license = load_and_verify_modkit(args.modkit_dir)
    else:
        modkit_files, modkit_license = load_and_verify_modkit_from_zip(args.modkit_from_zip)
    print("  [PASS] MH2p_SD_ModKit signed base verified (15 files, all SWDL SHA-1 exact match)")

    if args.self_test_mock:
        print("================ USB MODKIT SELF-TEST MOCK MODE (NO DIST/ WRITE) ================")
        with tempfile.TemporaryDirectory(prefix="hicar_usb_v20_mock_") as td:
            out_i = os.path.join(td, f"touareg_hicar_usb_v{VERSION}.zip")
            out_u = os.path.join(td, f"touareg_hicar_uninstall_usb_v{VERSION}.zip")
            mock_bin = make_synthetic_qnx_armv7_elf()
            sha_inst, sha_un = build_usb_packages(
                modkit_files, modkit_license, mock_bin, "<synthetic-v20-elf>", args.jar,
                out_i, out_u, args.license,
            )
            print("================ USB MODKIT SELF-TEST MOCK PASSED ================")
            print(f"  Mock Install ZIP   : {os.path.getsize(out_i):,d} B | SHA-256={sha_inst}")
            print(f"  Mock Uninstall ZIP : {os.path.getsize(out_u):,d} B | SHA-256={sha_un}")
            print("  Audit              : PASS (SWDL SHA-1, LF, POSIX, QNX ELF, Java 1.4, 0 privacy leaks)")
            print("==================================================================")
        return 0

    bin_bytes = open(args.bin, "rb").read()
    sha_inst, sha_un = build_usb_packages(
        modkit_files, modkit_license, bin_bytes, args.bin, args.jar,
        OUT_INSTALL_ZIP, OUT_UNINSTALL_ZIP, args.license,
    )
    print("================ STANDALONE HICAR USB PACKAGES READY ================")
    print(f"  Install ZIP   : {OUT_INSTALL_ZIP}")
    print(f"    Size        : {os.path.getsize(OUT_INSTALL_ZIP):,d} bytes")
    print(f"    SHA-256     : {sha_inst}")
    print(f"  Uninstall ZIP : {OUT_UNINSTALL_ZIP}")
    print(f"    Size        : {os.path.getsize(OUT_UNINSTALL_ZIP):,d} bytes")
    print(f"    SHA-256     : {sha_un}")
    print("  Audit         : PASS (SWDL SHA-1, LF, POSIX, QNX ELF, Java 1.4, 0 privacy leaks)")
    print("=====================================================================")
    return 0


if __name__ == "__main__":
    sys.exit(main())
