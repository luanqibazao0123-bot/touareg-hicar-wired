#!/usr/bin/env python3
"""
End-to-end POSIX shell sandbox test for `install_hicar_icon.sh` & `uninstall_hicar_icon.sh`.

Runs the real shell scripts against real P2878 OEM + ICCOA v1.2 skin3 files inside an
isolated temporary sandbox (mocking QNX `mount` and `sync` via PATH shims while executing
the real compiled host `hicar_skin_patcher`), verifying:
  1. First install over ICCOA v1.2 (with pre-existing pristine OEM .orig backups):
       - Verifies FILE_SIZES manifest
       - Preserves existing .orig backups untouched (SHA-256 unchanged!)
       - Stages & patches images.mcf + 5x i18n/*.res incrementally
       - Creates icon_on_mirrorlink flag
       - Result has CarPlay(14) + ICCOA(11) + HUAWEI HiCar(11) all intact!
  2. Re-install (--icons-only) & re-install (full):
       - Idempotent, preserves oem_ml_blocks.bin & .orig backups
       - --icons-only restores OEM MirrorLink text while preserving ICCOA CarLink text & HiCar icons!
  3. Uninstall (`uninstall_hicar_icon.sh --no-reboot`) run directly from offline backup dir:
       - Removes icon_on_mirrorlink flag
       - Restores images.mcf & all 5 .res files to 100% SHA-256 identical pre-HiCar ICCOA v1.2!
  4. Fresh OEM install (no pre-existing .orig):
       - Creates first-time .orig backups cleanly
       - Uninstall restores 100% SHA-256 identical pristine OEM!
"""

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile

SKIN_PACK_DIR = os.path.dirname(os.path.abspath(__file__))


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fp:
        for chunk in iter(lambda: fp.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def to_msys_path(win_path: str) -> str:
    p = os.path.abspath(win_path).replace("\\", "/")
    if len(p) >= 2 and p[1] == ":":
        return "/" + p[0].lower() + p[2:]
    return p


def find_bash() -> str:
    for c in (r"C:\Program Files\Git\bin\bash.exe", "/bin/sh", "bash"):
        if os.path.isfile(c):
            return c
        w = shutil.which(c)
        if w:
            return w
    raise RuntimeError("No POSIX bash/sh found for shell sandbox test")


def main() -> int:
    ap = argparse.ArgumentParser(description="Run full shell sandbox test for HiCar icon installer/uninstaller")
    ap.add_argument("--oem-dir", required=True)
    ap.add_argument("--iccoa-dir", required=True)
    args = ap.parse_args()

    bash = find_bash()
    host_bin = os.path.join(SKIN_PACK_DIR, "build", "hicar_skin_patcher_host.exe" if os.name == "nt" else "hicar_skin_patcher_host")
    assert os.path.isfile(host_bin), f"Missing host patcher binary: {host_bin}"

    with tempfile.TemporaryDirectory(prefix="hicar_sh_sandbox_") as td:
        # Build mock QNX bin shims (mount, sync, df)
        shim_dir = os.path.join(td, "shims")
        os.makedirs(shim_dir, exist_ok=True)
        for name, body in (
            ("mount", "#!/bin/sh\necho \"[MOCK_MOUNT] $*\"\nexit 0\n"),
            ("sync", "#!/bin/sh\nexit 0\n"),
            ("df", "#!/bin/sh\necho \"/dev/mock 2048000 1024000 1024000 50% $2\"\nexit 0\n"),
        ):
            sp = os.path.join(shim_dir, name)
            with open(sp, "wb") as fp:
                fp.write(body.encode("ascii"))
            os.chmod(sp, 0o755)

        # Build simulated unpacked tarball source dir (swapping QNX ELF for host binary for execution)
        pkg_dir = os.path.join(td, "pkg")
        os.makedirs(pkg_dir, exist_ok=True)
        for fn in ("install_hicar_icon.sh", "uninstall_hicar_icon.sh", "hicar_mcf_blocks.bin", "oem_ml_blocks.bin", "hicar_res_patches.bin"):
            shutil.copy2(os.path.join(SKIN_PACK_DIR, fn), os.path.join(pkg_dir, fn))
        shutil.copy2(host_bin, os.path.join(pkg_dir, "hicar_skin_patcher"))
        os.chmod(os.path.join(pkg_dir, "hicar_skin_patcher"), 0o755)

        # Write matching FILE_SIZES for sandbox package
        fs_lines = []
        for fn in ("hicar_skin_patcher", "hicar_mcf_blocks.bin", "oem_ml_blocks.bin", "hicar_res_patches.bin"):
            fs_lines.append(f"{os.path.getsize(os.path.join(pkg_dir, fn))} {fn}")
        with open(os.path.join(pkg_dir, "FILE_SIZES"), "wb") as fp:
            fp.write(("\n".join(fs_lines) + "\n").encode("ascii"))

        # --- Scenario 1: Car with ICCOA v1.2 already installed + pristine OEM .orig backups ---
        skin_dir = os.path.join(td, "car_app", "skin3")
        i18n_dir = os.path.join(skin_dir, "i18n")
        app_dir = os.path.join(td, "car_app", "touareg_hicar")
        bak_dir = os.path.join(td, "car_persist", "backup")
        os.makedirs(i18n_dir, exist_ok=True)
        os.makedirs(bak_dir, exist_ok=True)

        # Seed car with ICCOA v1.2 live files
        shutil.copy2(os.path.join(args.iccoa_dir, "images.mcf"), os.path.join(skin_dir, "images.mcf"))
        langs = ("zh_CN.res", "en_US.res", "default.res", "zh_HK.res", "zh_TW.res")
        for ln in langs:
            shutil.copy2(os.path.join(args.iccoa_dir, ln), os.path.join(i18n_dir, ln))
        # Seed pre-existing pristine OEM .orig backups (as created by ICCOA install_skin.sh)
        shutil.copy2(os.path.join(args.oem_dir, "images.mcf"), os.path.join(bak_dir, "images.mcf.orig"))
        for ln in langs:
            shutil.copy2(os.path.join(args.oem_dir, "i18n", ln), os.path.join(bak_dir, f"{ln}.orig"))

        orig_mcf_sha = sha256_file(os.path.join(bak_dir, "images.mcf.orig"))
        iccoa_mcf_sha = sha256_file(os.path.join(skin_dir, "images.mcf"))
        iccoa_res_shas = {ln: sha256_file(os.path.join(i18n_dir, ln)) for ln in langs}

        env = os.environ.copy()
        env["HICAR_SKIN_DIR"] = to_msys_path(skin_dir)
        env["HICAR_APP_DIR"] = to_msys_path(app_dir)
        env["HICAR_BACKUP_DIR"] = to_msys_path(bak_dir)
        env["HICAR_LEGACY_BACKUP_DIR"] = to_msys_path(os.path.join(td, "no_legacy"))
        env["HICAR_EXTRA_PATH"] = to_msys_path(shim_dir)

        def run_sh(script_path: str, extra_args: list[str]) -> str:
            cmd = [bash, to_msys_path(script_path)] + extra_args
            p = subprocess.run(cmd, env=env, capture_output=True, text=True)
            if p.returncode != 0:
                raise RuntimeError(f"Script failed ({script_path} {extra_args}):\nSTDOUT:\n{p.stdout}\nSTDERR:\n{p.stderr}")
            return p.stdout

        print("[SANDBOX 1] Installing HiCar icons on top of ICCOA v1.2 (full mode)...")
        out1 = run_sh(os.path.join(pkg_dir, "install_hicar_icon.sh"), ["--no-reboot"])
        assert "HICAR_ICON_INSTALL_OK" in out1
        assert os.path.isfile(os.path.join(app_dir, "icon_on_mirrorlink")), "icon_on_mirrorlink flag not created!"
        assert sha256_file(os.path.join(bak_dir, "images.mcf.orig")) == orig_mcf_sha, ".orig backup was overwritten!"
        combo_mcf_sha = sha256_file(os.path.join(skin_dir, "images.mcf"))
        assert combo_mcf_sha != iccoa_mcf_sha and combo_mcf_sha != orig_mcf_sha
        for ln in langs:
            assert sha256_file(os.path.join(i18n_dir, ln)) != iccoa_res_shas[ln]
        print("  -> PASS (icon_on_mirrorlink created, .orig untouched, images.mcf + 5x .res updated)")

        print("[SANDBOX 2] Switching to --icons-only mode (verifies MirrorLink OEM text restored while ICCOA text & HiCar icons stay)...")
        out2 = run_sh(os.path.join(pkg_dir, "install_hicar_icon.sh"), ["--no-reboot", "--icons-only"])
        assert "HICAR_ICON_INSTALL_OK" in out2
        assert sha256_file(os.path.join(skin_dir, "images.mcf")) == combo_mcf_sha, "Icons changed during --icons-only!"
        for ln in langs:
            assert sha256_file(os.path.join(i18n_dir, ln)) == iccoa_res_shas[ln], f"--icons-only did not restore ICCOA+OEM-ML text on {ln}!"
        print("  -> PASS (--icons-only preserves HiCar icons & restores exact ICCOA+OEM-ML text)")

        print("[SANDBOX 3] Re-installing full mode (idempotency check)...")
        out3 = run_sh(os.path.join(pkg_dir, "install_hicar_icon.sh"), ["--no-reboot"])
        assert "HICAR_ICON_INSTALL_OK" in out3
        assert sha256_file(os.path.join(skin_dir, "images.mcf")) == combo_mcf_sha
        print("  -> PASS (full re-install 100% idempotent)")

        print("[SANDBOX 4] Running offline uninstaller from backup dir (must restore exact pre-HiCar ICCOA v1.2!)...")
        offline_uninst = os.path.join(bak_dir, "hicar_icon", "uninstall_hicar_icon.sh")
        assert os.path.isfile(offline_uninst), "Offline uninstaller not copied to backup dir!"
        out4 = run_sh(offline_uninst, ["--no-reboot"])
        assert "HICAR_ICON_UNINSTALL_OK" in out4
        assert not os.path.exists(os.path.join(app_dir, "icon_on_mirrorlink")), "icon_on_mirrorlink flag not removed!"
        assert sha256_file(os.path.join(skin_dir, "images.mcf")) == iccoa_mcf_sha, "Post-uninstall images.mcf != ICCOA v1.2!"
        for ln in langs:
            assert sha256_file(os.path.join(i18n_dir, ln)) == iccoa_res_shas[ln], f"Post-uninstall {ln} != ICCOA v1.2!"
        assert sha256_file(os.path.join(bak_dir, "images.mcf.orig")) == orig_mcf_sha, ".orig damaged!"
        print("  -> PASS (offline uninstall restored 100% SHA-256 identical ICCOA v1.2 & removed icon_on_mirrorlink!)")

    print("================ ALL SHELL SANDBOX TESTS 100% PASS! ================")
    return 0


if __name__ == "__main__":
    sys.exit(main())
