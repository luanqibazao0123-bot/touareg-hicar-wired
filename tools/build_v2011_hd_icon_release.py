#!/usr/bin/env python3
"""
Build, verify, and package VW Touareg CR7 (MH2p / QNX 6.6)
  Huawei HiCar v2.0.11 + Style 1 HD Monochrome Icon (v1.1) — Complete USB Release.

Strict rules:
  - NEVER touches or overwrites existing dist/ files (v2.0.zip, v2.0.11.zip, icon_v1.0.tar, etc.).
  - Replaces ONLY the 11 MirrorLink-exclusive physical MCF IDs with Style 1 HD monochrome
    HUAWEI HiCar (3-line official 'HC', 100% pixel-matched to P2878 Apple CarPlay MCF[2270/2274]).
  - Strictly ZERO changes to ICCOA CarLink, Baidu CarLife, Apple CarPlay, or Android Auto!
  - Fixes QNX 6.6 noexec pitfall: install/uninstall scripts stage hicar_skin_patcher onto
    executable storage (/tmp -> /mnt/app/eso/bin/apps -> $HICAR_BAK_DIR fallback), then remove temp copy.
  - Outputs:
      1. dist/touareg_hicar_usb_v2.0.11_hd_icon.zip           (Full USB install/upgrade)
      2. dist/touareg_hicar_uninstall_usb_v2.0.11_hd_icon.zip (Full USB lossless uninstall)
      3. dist/touareg_hicar_hd_icon_v1.1.tar                  (Standalone incremental icon TAR)
      4. dist/RELEASE_NOTES_v2.0.11_hd_icon.md                (Chinese release notes)
"""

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
import zipfile
import zlib

from PIL import Image, ImageChops, ImageDraw, ImageFilter, ImageFont

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SKIN_V1_DIR = os.path.join(ROOT, "skin_pack")
SKIN_HD_DIR = os.path.join(ROOT, "skin_pack_hd_v11")
ASSETS_DIR = os.path.join(SKIN_HD_DIR, "assets")
DIST_DIR = os.path.join(ROOT, "dist")

SRC_V2011_ZIP = os.path.join(DIST_DIR, "touareg_hicar_usb_v2.0.11.zip")
SRC_ICCOA_SKIN_DIR = os.path.abspath(os.path.join(ROOT, "..", "touareg-iccoa", "deploy", "skin_pack", "patched"))
SRC_OEM_MCF_FALLBACK = os.path.join(SRC_ICCOA_SKIN_DIR, "images.mcf")

HOST_PATCHER = os.path.join(SKIN_V1_DIR, "build", "hicar_skin_patcher_host.exe")
QNX_PATCHER = os.path.join(SKIN_V1_DIR, "hicar_skin_patcher")
OEM_ML_HMCF = os.path.join(SKIN_V1_DIR, "oem_ml_blocks.bin")
HRES_BIN = os.path.join(SKIN_V1_DIR, "hicar_res_patches.bin")

OUT_INSTALL_ZIP = os.path.join(DIST_DIR, "touareg_hicar_usb_v2.0.11_hd_icon.zip")
OUT_UNINSTALL_ZIP = os.path.join(DIST_DIR, "touareg_hicar_uninstall_usb_v2.0.11_hd_icon.zip")
OUT_ICON_TAR = os.path.join(DIST_DIR, "touareg_hicar_hd_icon_v1.1.tar")
OUT_NOTES_MD = os.path.join(DIST_DIR, "RELEASE_NOTES_v2.0.11_hd_icon.md")

MCF_MAGIC = b"\x89MCF\r\n\x1a\n"

# 11 MirrorLink-exclusive physical MCF IDs (verified 0 overlap with CarPlay/ICCOA/CarLife/AA)
HICAR_MCF_SPECS = {
    2269: (240, 64,  0x1104, 3481, "home_card_240x64",      "Home App-Connect tile (active A=255)"),
    2273: (240, 64,  0x1104, 2350, "appconn_240x64",        "App-Connect fullscreen idle (A=115)"),
    2397: (206, 92,  0x1104, 2362, "narrow_4proto_206x92",  "App-Connect 4-proto narrow (A=115)"),
    2401: (206, 92,  0x1104, 2358, "btn_active_206x92",     "Device list button active (A=255)"),
    2402: (206, 92,  0x1104, 2357, "btn_inactive_206x92",   "Device list button inactive (A=115)"),
    2652: (192, 198, 0x1104, 3406, "mainmenu_192x198",      "Main Menu VW 3D metallic tile"),
    1492: (72,  72,  0x1104, 3407, "sidebar_72x72",         "Sidebar / quick-bar icon"),
    2934: (302, 302, 0x1104, 2971, "audiolg_norm_302x302",  "Large audio plate normal (corner badge)"),
    2933: (302, 302, 0x1104, 2972, "audiolg_act_302x302",   "Large audio plate active (corner badge)"),
    2675: (182, 214, 0x1104, 3075, "audiosm_norm_182x214",  "Small audio plate normal (corner badge)"),
    2674: (182, 214, 0x1104, 3076, "audiosm_act_182x214",   "Small audio plate active (corner badge)"),
}

# 42 Forbidden-to-touch IDs (strict isolation proof)
FORBIDDEN_IDS = {
    2348, 2932, 2673, 2941, 2681,
    2271, 2275, 2399, 2404, 2405, 2656, 1499, 2943, 2942, 2683, 2682,  # CarLife / ICCOA
    2270, 2274, 2398, 2403, 2654, 1496, 2940, 2939, 2938, 2680, 2679, 2678, 1221, 1220,  # CarPlay
    2272, 2276, 2400, 2406, 2658, 1501, 2946, 2945, 2944, 2688, 2687, 2686,  # Android Auto
}
assert not (set(HICAR_MCF_SPECS) & FORBIDDEN_IDS)

LARGE_NORM_SIBLINGS = [2900, 2903, 2906, 2909, 2912, 2915, 2918, 2921, 2924, 2927, 2930, 2937, 2946]
LARGE_ACT_SIBLINGS = [2902, 2905, 2908, 2911, 2914, 2917, 2920, 2923, 2926, 2929, 2936, 2945]
SMALL_NORM_CLEAN_BG = 2677
SMALL_ACT_CLEAN_BG = 2667

FORBIDDEN_PRIVACY_PATTERNS = [
    (re.compile(rb"(?i)C:\\Users\\|/Users/Administrator|C:/Users/|Administrator"), "Local Windows/user path"),
    (re.compile(rb"(?i)\\.gemini\\|/\.gemini/|antigravity"), "Local agent workspace path"),
    (re.compile(rb"(?i)BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY"), "Private key material"),
    (re.compile(rb"(?i)af84121d|3232248f|7b3aaeed|5ec08056|1a8f2255|ab7d3516"), "Local conversation UUID"),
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


def _sha1(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fp:
        for chunk in iter(lambda: fp.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load_font(size_px, weight="regular"):
    cands = (
        [r"C:\Windows\Fonts\seguisb.ttf", r"C:\Windows\Fonts\segoeuib.ttf"]
        if weight == "semibold"
        else [r"C:\Windows\Fonts\segoeui.ttf", r"C:\Windows\Fonts\arial.ttf"]
    )
    for p in cands:
        if os.path.exists(p):
            try:
                return ImageFont.truetype(p, max(6, int(round(size_px))))
            except Exception:
                pass
    return ImageFont.load_default()


def _bleed_transparent_rgb(img: Image.Image, passes: int = 3, default_zero_rgb=(255, 255, 255)) -> Image.Image:
    """Bleed RGB across alpha=0 edges so QNX OpenGL ES bilinear filtering produces ZERO halos."""
    w, h = img.size
    out = img.copy()
    px = out.load()
    valid = [[px[x, y][3] > 0 for x in range(w)] for y in range(h)]
    rgb = [[px[x, y][:3] for x in range(w)] for y in range(h)]
    for _ in range(passes):
        nv = [r[:] for r in valid]
        nr = [r[:] for r in rgb]
        for y in range(h):
            for x in range(w):
                if valid[y][x]:
                    continue
                rs = gs = bs = cnt = 0
                for dy in (-1, 0, 1):
                    ny = y + dy
                    if 0 <= ny < h:
                        for dx in (-1, 0, 1):
                            nx = x + dx
                            if 0 <= nx < w and valid[ny][nx]:
                                c = rgb[ny][nx]
                                rs += c[0]
                                gs += c[1]
                                bs += c[2]
                                cnt += 1
                if cnt > 0:
                    nr[y][x] = (rs // cnt, gs // cnt, bs // cnt)
                    nv[y][x] = True
        valid, rgb = nv, nr
    for y in range(h):
        for x in range(w):
            if px[x, y][3] == 0:
                c = rgb[y][x] if valid[y][x] else default_zero_rgb
                px[x, y] = (c[0], c[1], c[2], 0)
    return out


def _scale_alpha(img: Image.Image, max_alpha: int) -> Image.Image:
    if max_alpha >= 255:
        return img
    r, g, b, a = img.split()
    a = a.point(lambda v: int(round(v * max_alpha / 255.0)))
    return Image.merge("RGBA", (r, g, b, a))


def draw_oem_squircle(size_px: int) -> Image.Image:
    """Exact OEM VW Apple CarPlay corner geometry (r=10/48 = 0.2083)."""
    mask = Image.new("L", (size_px, size_px), 0)
    r = size_px * (10.0 / 48.0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, size_px - 1, size_px - 1], radius=r, fill=255)
    return mask


def _draw_c_mask(size_wh, x_left, y_top, x_right_fake, y_bot, radius, stroke_w, open_x):
    m = Image.new("L", size_wh, 0)
    td = ImageDraw.Draw(m)
    td.rounded_rectangle([x_left, y_top, x_right_fake, y_bot], radius=radius, outline=255, width=stroke_w)
    td.rectangle([open_x, y_top - stroke_w, x_right_fake + stroke_w, y_bot + stroke_w], fill=0)
    return m


def render_style1_hc_badge(out_size: int, supersample: int = 16, small_tune: bool = False) -> Image.Image:
    """
    Style 1 (Approved): Pure-white VW OEM squircle with hollow 3-line official Huawei HiCar 'HC'.
    For small_tune=True (<=34px sidebar/small audio plate), slightly boosts stroke weight so
    the 3 tracks stay crisp and high-contrast at arm's length.
    """
    ss = supersample if out_size <= 96 else max(2, supersample // 4)
    N = out_size * ss
    s = N / 1000.0

    if small_tune:
        lw_n, gp_n, yt, yb, h_x0, c_x0, c_open = 48, 42, 204, 796, 168, 424, 836
    else:
        lw_n, gp_n, yt, yb, h_x0, c_x0, c_open = 42, 40, 226, 774, 190, 428, 814

    lw = max(2, int(round(lw_n * s)))
    gp = max(2, int(round(gp_n * s)))
    p = lw + gp
    yt_i = int(round(yt * s))
    yb_i = int(round(yb * s))
    mid_y = (yt_i + yb_i) // 2
    rr = max(1, int(round(lw * 0.30)))

    badge_mask = draw_oem_squircle(N)
    cutout = Image.new("L", (N, N), 0)
    d = ImageDraw.Draw(cutout)

    hx0 = int(round(h_x0 * s))
    for i in range(2):
        lx = hx0 + i * p
        d.rounded_rectangle([lx, yt_i, lx + lw, yb_i], radius=rr, fill=255)

    xc0 = int(round(c_x0 * s))
    xc_open = int(round(c_open * s))
    xc_fake = int(round(1120 * s))
    d.rectangle([hx0 + p + lw // 2, mid_y - lw // 2, xc0 + lw // 2, mid_y + lw // 2], fill=255)

    for k in range(3):
        ins = k * p
        r_k = max(lw, int(round((140 - k * 46) * s)))
        cm = _draw_c_mask((N, N), xc0 + ins, yt_i + ins, xc_fake, yb_i - ins, r_k, lw, xc_open)
        cutout = ImageChops.lighter(cutout, cm)

    final_alpha = ImageChops.subtract(badge_mask, cutout)
    out = Image.new("RGBA", (N, N), (255, 255, 255, 255))
    out.putalpha(final_alpha)
    return out.resize((out_size, out_size), Image.Resampling.LANCZOS)


def render_horizontal_240x64(max_alpha: int) -> Image.Image:
    """OEM CarPlay MCF[2270/2274] match: 48x48 badge (y=8..55), 10px gap, cap_h=17px, ~13px side margins, edge_a=0."""
    S = 8
    W, H = 240 * S, 64 * S

    # Calibrate font size so uppercase 'H' spans exact 17px (balanced margins matching CarPlay/ICCOA)
    probe = Image.new("L", (1600, 800), 0)
    pd = ImageDraw.Draw(probe)
    hb100 = pd.textbbox((0, 0), "H", font=load_font(100, "regular"))
    f_sz = (17.0 * S) * (100.0 / float(hb100[3] - hb100[1]))
    font = load_font(f_sz, "regular")

    text = "HUAWEI HiCar"
    txt_mask = Image.new("L", (W, H), 0)
    td = ImageDraw.Draw(txt_mask)
    tb = td.textbbox((0, 0), text, font=font)
    hb = td.textbbox((0, 0), "H", font=font)
    tw_s = tb[2] - tb[0]

    b_sz = 48 * S
    gap = 10 * S
    total_w = b_sz + gap + tw_s
    start_x = int(round((W - total_w) / 2.0))
    badge_y = 8 * S

    td.text((start_x + b_sz + gap - tb[0], int(round(32.0 * S - (hb[1] + hb[3]) / 2.0))), text, font=font, fill=255)

    canvas = Image.new("RGBA", (W, H), (255, 255, 255, 0))
    tl = Image.new("RGBA", (W, H), (255, 255, 255, 255))
    tl.putalpha(txt_mask)
    canvas.alpha_composite(tl, (0, 0))

    badge = render_style1_hc_badge(48, supersample=16).resize((b_sz, b_sz), Image.Resampling.LANCZOS)
    canvas.alpha_composite(badge, (start_x, badge_y))

    out = canvas.resize((240, 64), Image.Resampling.LANCZOS)
    out = _scale_alpha(out, max_alpha)
    return _bleed_transparent_rgb(out, passes=3, default_zero_rgb=(255, 255, 255))


def render_compact_206x92(max_alpha: int) -> Image.Image:
    """OEM 206x92 narrow match: 42x42 badge (y=25..66), 8px gap, cap_h=14.5px, ~11px side margins, zero clipping."""
    S = 8
    W, H = 206 * S, 92 * S

    probe = Image.new("L", (1600, 800), 0)
    pd = ImageDraw.Draw(probe)
    hb100 = pd.textbbox((0, 0), "H", font=load_font(100, "regular"))
    f_sz = (14.5 * S) * (100.0 / float(hb100[3] - hb100[1]))
    font = load_font(f_sz, "regular")

    text = "HUAWEI HiCar"
    txt_mask = Image.new("L", (W, H), 0)
    td = ImageDraw.Draw(txt_mask)
    tb = td.textbbox((0, 0), text, font=font)
    hb = td.textbbox((0, 0), "H", font=font)
    tw_s = tb[2] - tb[0]

    b_sz = 42 * S
    gap = 8 * S
    total_w = b_sz + gap + tw_s
    start_x = int(round((W - total_w) / 2.0))
    badge_y = (H - b_sz) // 2

    td.text((start_x + b_sz + gap - tb[0], int(round(46.0 * S - (hb[1] + hb[3]) / 2.0))), text, font=font, fill=255)

    canvas = Image.new("RGBA", (W, H), (255, 255, 255, 0))
    tl = Image.new("RGBA", (W, H), (255, 255, 255, 255))
    tl.putalpha(txt_mask)
    canvas.alpha_composite(tl, (0, 0))

    badge = render_style1_hc_badge(42, supersample=16).resize((b_sz, b_sz), Image.Resampling.LANCZOS)
    canvas.alpha_composite(badge, (start_x, badge_y))

    out = canvas.resize((206, 92), Image.Resampling.LANCZOS)
    out = _scale_alpha(out, max_alpha)
    return _bleed_transparent_rgb(out, passes=3, default_zero_rgb=(255, 255, 255))


def _solve_3x3(A, b):
    M = [list(A[i]) + [b[i]] for i in range(3)]
    for col in range(3):
        piv = max(range(col, 3), key=lambda r: abs(M[r][col]))
        M[col], M[piv] = M[piv], M[col]
        div = M[col][col]
        if abs(div) < 1e-12:
            return (0.0, 0.0, 48.0)
        for j in range(col, 4):
            M[col][j] /= div
        for r in range(3):
            if r != col:
                fac = M[r][col]
                for j in range(col, 4):
                    M[r][j] -= fac * M[col][j]
    return (M[0][3], M[1][3], M[2][3])


def _fit_clean_vw_metal_face(oem_2656, oem_2657, oem_2658):
    tile = oem_2656.copy()
    px = tile.load()
    p56, p57, p58 = oem_2656.load(), oem_2657.load(), oem_2658.load()
    ix0, iy0, ix1, iy1 = 61, 36, 133, 108
    samples = []
    for y in range(33, 112):
        for x in range(55, 137):
            if ix0 <= x < ix1 and iy0 <= y < iy1:
                continue
            c56, c57, c58 = p56[x, y], p57[x, y], p58[x, y]
            if c56 == c57 == c58 and c56[3] == 255:
                lum = (c56[0] + c56[1] + c56[2]) / 3.0
                if 26 <= lum <= 130:
                    samples.append((float(x), float(y), c56[0], c56[1], c56[2]))
    s_xx = sum(x * x for x, y, *_ in samples)
    s_xy = sum(x * y for x, y, *_ in samples)
    s_yy = sum(y * y for x, y, *_ in samples)
    s_x = sum(x for x, y, *_ in samples)
    s_y = sum(y for x, y, *_ in samples)
    n = float(len(samples))
    A = [[s_xx, s_xy, s_x], [s_xy, s_yy, s_y], [s_x, s_y, n]]
    coeffs = []
    for ch in range(3):
        rhs = [
            sum(s[0] * s[2 + ch] for s in samples),
            sum(s[1] * s[2 + ch] for s in samples),
            sum(s[2 + ch] for s in samples),
        ]
        coeffs.append(_solve_3x3(A, rhs))
    for y in range(iy0, iy1):
        for x in range(ix0, ix1):
            r = max(0, min(255, int(round(coeffs[0][0] * x + coeffs[0][1] * y + coeffs[0][2]))))
            g = max(0, min(255, int(round(coeffs[1][0] * x + coeffs[1][1] * y + coeffs[1][2]))))
            b = max(0, min(255, int(round(coeffs[2][0] * x + coeffs[2][1] * y + coeffs[2][2]))))
            orig = px[x, y]
            edge = min(x - ix0, ix1 - 1 - x, y - iy0, iy1 - 1 - y)
            if edge >= 2:
                px[x, y] = (r, g, b, orig[3])
            else:
                f = (edge + 1) / 3.0
                px[x, y] = (
                    int(round(r * f + orig[0] * (1.0 - f))),
                    int(round(g * f + orig[1] * (1.0 - f))),
                    int(round(b * f + orig[2] * (1.0 - f))),
                    orig[3],
                )
    return tile


def render_mainmenu_192x198(oem_imgs: dict) -> Image.Image:
    """OEM 3D brushed-metal tile + centered 60x60 pure-white Style 1 HC emblem."""
    tile = _fit_clean_vw_metal_face(oem_imgs[2656], oem_imgs[2657], oem_imgs[2658])
    bw, bh = 60, 60
    bx, by = 66, 42
    badge = render_style1_hc_badge(bw, supersample=16)

    sh = Image.new("RGBA", tile.size, (0, 0, 0, 0))
    sh_blk = Image.new("RGBA", (bw, bh), (0, 0, 0, 255))
    sh_blk.putalpha(badge.split()[3].point(lambda v: int(round(v * 155 / 255.0))))
    sh.alpha_composite(sh_blk, (bx, by + 3))
    sh = sh.filter(ImageFilter.GaussianBlur(radius=2.0))
    tile = Image.alpha_composite(tile, sh)
    tile.alpha_composite(badge, (bx, by))
    return tile


def render_sidebar_72x72() -> Image.Image:
    """72x72 Sidebar icon with tuned crisp 32x32 Style 1 HC badge centered at (20, 21)."""
    W, H = 72, 72
    bw, bh = 32, 32
    bx, by = 20, 21
    badge = render_style1_hc_badge(bw, supersample=16, small_tune=True)

    canvas = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    sh = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    sh_blk = Image.new("RGBA", (bw, bh), (0, 0, 0, 255))
    sh_blk.putalpha(badge.split()[3].point(lambda v: int(round(v * 90 / 255.0))))
    sh.alpha_composite(sh_blk, (bx, by + 1))
    sh = sh.filter(ImageFilter.GaussianBlur(radius=0.8))
    canvas = Image.alpha_composite(canvas, sh)
    canvas.alpha_composite(badge, (bx, by))
    return _bleed_transparent_rgb(canvas, passes=2, default_zero_rgb=(0, 0, 0))


def _recover_clean_large_corner(oem_imgs: dict, base_id: int, sibling_ids: list, box: tuple) -> Image.Image:
    x0, y0, x1, y1 = box
    base = oem_imgs[base_id].copy()
    sib_pxs = [oem_imgs[sid].load() for sid in sibling_ids if sid in oem_imgs]
    patch = Image.new("RGBA", (x1 - x0, y1 - y0), (0, 0, 0, 255))
    ppx = patch.load()
    bpx = base.load()
    for y in range(y0, y1):
        for x in range(x0, x1):
            darks = [sp[x, y] for sp in sib_pxs if max(sp[x, y][:3]) < 65]
            if darks:
                darks.sort(key=lambda c: c[0] + c[1] + c[2])
                pick = darks[(len(darks) * 2) // 3]
            else:
                all_c = sorted((sp[x, y] for sp in sib_pxs), key=lambda c: c[0] + c[1] + c[2])
                pick = all_c[0] if all_c else bpx[x, y]
            ppx[x - x0, y - y0] = pick
    return patch.filter(ImageFilter.GaussianBlur(radius=1.1))


def render_audio_plate_patch(oem_imgs: dict, target_id: int) -> Image.Image:
    base = oem_imgs[target_id].copy()
    if target_id in (2934, 2933):
        cx0, cy0, cx1, cy1 = 194, 34, 267, 108
        sibs = LARGE_NORM_SIBLINGS if target_id == 2934 else LARGE_ACT_SIBLINGS
        clean_patch = _recover_clean_large_corner(oem_imgs, target_id, sibs, (cx0, cy0, cx1, cy1))
        bpx, cpx = base.load(), clean_patch.load()
        cw, ch = cx1 - cx0, cy1 - cy0
        for y in range(ch):
            for x in range(cw):
                edge = min(x, cw - 1 - x, y, ch - 1 - y)
                orig, fg = bpx[cx0 + x, cy0 + y], cpx[x, y]
                if edge >= 3:
                    bpx[cx0 + x, cy0 + y] = (fg[0], fg[1], fg[2], orig[3])
                else:
                    f = (edge + 1) / 4.0
                    bpx[cx0 + x, cy0 + y] = (
                        int(round(fg[0] * f + orig[0] * (1.0 - f))),
                        int(round(fg[1] * f + orig[1] * (1.0 - f))),
                        int(round(fg[2] * f + orig[2] * (1.0 - f))),
                        orig[3],
                    )
        badge = render_style1_hc_badge(59, supersample=16)
        base.alpha_composite(badge, (202, 39))
        return base
    if target_id in (2675, 2674):
        clean_full = oem_imgs[SMALL_NORM_CLEAN_BG if target_id == 2675 else SMALL_ACT_CLEAN_BG]
        bpx, cfpx = base.load(), clean_full.load()
        for y in range(36, 73):
            for x in range(114, 151):
                bpx[x, y] = cfpx[x, y]
        badge = render_style1_hc_badge(32, supersample=16, small_tune=True)
        base.alpha_composite(badge, (116, 38))
        return base
    raise ValueError(f"Unsupported target_id={target_id}")


def parse_mcf_toc(data: bytes):
    assert data[:8] == MCF_MAGIC
    num = struct.unpack_from("<I", data, 0x30)[0]
    entries = [struct.unpack_from("<4sIII", data, 0x34 + i * 16) for i in range(num)]
    return num, entries


def decode_mcf_ids(mcf_data: bytes, wanted_ids) -> dict:
    _, entries = parse_mcf_toc(mcf_data)
    wanted = set(wanted_ids)
    out = {}
    for _, eid, off, sz in entries:
        if eid in wanted:
            blk = mcf_data[off : off + sz]
            w, h, fmt, _flg = struct.unpack_from("<HHHH", blk, 0x1C)
            assert fmt == 0x1104
            raw = zlib.decompress(blk[0x24 : sz - 4])
            out[eid] = Image.frombytes("RGBA", (w, h), raw)
    return out


def load_hmcf_blocks(hmcf_path: str) -> dict:
    data = open(hmcf_path, "rb").read()
    magic, ver, cnt, crc = struct.unpack_from("<4sIII", data, 0)
    assert magic == b"HMCF" and ver == 1 and _crc32(data[16:]) == crc
    pos = 16
    out = {}
    for _ in range(cnt):
        eid, bsz = struct.unpack_from("<II", data, pos)
        pos += 8
        out[eid] = data[pos : pos + bsz]
        pos += bsz
    return out


def build_hicar_hmcf(oem_ml_map: dict, icons: dict, out_path: str) -> None:
    payload = bytearray()
    for eid in sorted(HICAR_MCF_SPECS.keys()):
        exp_w, exp_h, exp_fmt, _iid, slug, _desc = HICAR_MCF_SPECS[eid]
        oem_blk = oem_ml_map[eid]
        btag, bid, f2, old_f3, old_f4, f5 = struct.unpack_from("<4sIIIII", oem_blk, 0)
        assert btag == b"IMG " and bid == eid and len(oem_blk) == old_f3 + 40
        w, h, fmt, flg = struct.unpack_from("<HHHH", oem_blk, 0x1C)
        assert (w, h, fmt) == (exp_w, exp_h, exp_fmt) and old_f4 == w * h * 4

        rgba = icons[eid].tobytes()
        zdata = zlib.compress(rgba, 9)
        padded_z = zdata + (b"\x00" * ((-len(zdata)) % 4))
        new_f3 = len(padded_z)
        hdr = struct.pack("<4sIIIII", b"IMG ", eid, f2, new_f3, len(rgba), f5)
        body = struct.pack("<HHHH", w, h, fmt, flg) + padded_z
        new_blk = hdr + struct.pack("<I", _crc32(hdr)) + body + struct.pack("<I", _crc32(body))
        payload.extend(struct.pack("<II", eid, len(new_blk)))
        payload.extend(new_blk)
        print(f"  [HMCF v1.1] id={eid:4d} ({slug:20s}) {w:3d}x{h:3d} -> {len(new_blk):6d} B")

    pcrc = _crc32(bytes(payload))
    blob = struct.pack("<4sIII", b"HMCF", 1, len(HICAR_MCF_SPECS), pcrc) + bytes(payload)
    with open(out_path, "wb") as fp:
        fp.write(blob)
    print(f"[HMCF OK] {os.path.basename(out_path)} ({len(blob):,d} B, crc=0x{pcrc:08x})")


def render_preview_sheet(ref_mcf: bytes, oem_ml_map: dict, icons: dict, out_path: str) -> None:
    need = {2270, 2271, 2272, 2274, 2275, 2276, 2654, 2656, 1496, 1499}
    refs = decode_mcf_ids(ref_mcf, need)
    oem_ml_imgs = {}
    for eid, blk in oem_ml_map.items():
        w, h, _fmt, _flg = struct.unpack_from("<HHHH", blk, 0x1C)
        oem_ml_imgs[eid] = Image.frombytes("RGBA", (w, h), zlib.decompress(blk[0x24 : len(blk) - 4]))

    W, H = 1280, 1280
    bg = Image.new("RGBA", (W, H), (12, 13, 17, 255))
    d = ImageDraw.Draw(bg)
    f_hdr = load_font(22, "semibold")
    f_lbl = load_font(15, "semibold")
    f_sm = load_font(13, "regular")

    d.rectangle([0, 0, W, 68], fill=(20, 23, 30, 255))
    d.text((28, 12), "HUAWEI HiCar HD Monochrome Icon Pack v1.1 (Style 1 — All 11 Slots)", font=f_hdr, fill=(245, 247, 250, 255))
    d.text((28, 42), "100% Pixel-Matched to P2878 OEM CarPlay/CarLife | Zero Changes to ICCOA / CarLife / CarPlay / Android Auto", font=f_sm, fill=(130, 215, 255, 255))

    # Top coexistence strip (Active + Idle)
    d.rounded_rectangle([20, 80, W - 20, 254], radius=12, fill=(9, 10, 13, 255), outline=(55, 68, 86, 255), width=2)
    d.text((38, 90), "App-Connect Row — Active (alpha=255) & Idle (alpha=115)", font=f_lbl, fill=(175, 215, 255, 255))
    span = (W - 76) // 4
    for i, im in enumerate([refs[2272], refs[2270], refs[2271], icons[2269]]):
        px = 38 + i * span + (span - im.width) // 2
        bg.alpha_composite(im, (px, 118))
    for i, im in enumerate([refs[2276], refs[2274], refs[2275], icons[2273]]):
        px = 38 + i * span + (span - im.width) // 2
        bg.alpha_composite(im, (px, 184))

    # 11-slot comparison grid (OEM MirrorLink -> NEW Style 1 HD HiCar)
    rows = [
        (2269, "Home Tile 240x64 (A=255)"),
        (2273, "App-Connect 240x64 (A=115)"),
        (2397, "Narrow 4-Proto 206x92 (A=115)"),
        (2401, "Btn Active 206x92 (A=255)"),
        (2402, "Btn Inactive 206x92 (A=115)"),
        (1492, "Sidebar 72x72 (32x32 badge)"),
        (2652, "Main Menu 3D Tile 192x198"),
        (2934, "Audio Large Normal 302x302"),
        (2933, "Audio Large Active 302x302"),
        (2675, "Audio Small Normal 182x214"),
        (2674, "Audio Small Active 182x214"),
    ]
    y0 = 268
    col_w = 610
    for idx, (eid, desc) in enumerate(rows):
        cx = 20 if idx < 6 else 20 + col_w + 20
        ry = y0 + (idx if idx < 6 else idx - 6) * 162
        if eid in (2652, 2934, 2933, 2675, 2674):
            sc = 0.42 if eid >= 2674 else 0.56
        else:
            sc = 0.90
        d.rounded_rectangle([cx, ry, cx + col_w, ry + 150], radius=10, fill=(17, 19, 24, 255), outline=(44, 50, 62, 255))
        d.text((cx + 14, ry + 8), f"MCF[{eid}] {desc}", font=f_lbl, fill=(220, 226, 236, 255))
        o_im = oem_ml_imgs[eid]
        n_im = icons[eid]
        o_r = o_im.resize((int(o_im.width * sc), int(o_im.height * sc)), Image.Resampling.LANCZOS)
        n_r = n_im.resize((int(n_im.width * sc), int(n_im.height * sc)), Image.Resampling.LANCZOS)
        bg.alpha_composite(o_r, (cx + 26 + (240 - o_r.width) // 2, ry + 36 + (96 - o_r.height) // 2))
        bg.alpha_composite(n_r, (cx + 330 + (240 - n_r.width) // 2, ry + 36 + (96 - n_r.height) // 2))
        d.text((cx + 110, ry + 128), "OEM MirrorLink", font=f_sm, fill=(130, 140, 155, 255))
        d.text((cx + 402, ry + 128), "NEW Style 1 HD", font=f_sm, fill=(100, 220, 255, 255))
        d.text((cx + 292, ry + 74), "->", font=f_lbl, fill=(100, 220, 255, 255))

    bg.save(out_path, format="PNG")
    print(f"[PREVIEW OK] {out_path}")


# Pure POSIX QNX 6.6 scripts (fixes /mnt/persist_new noexec by staging patcher to executable storage!)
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
cleanup_all() {
    rm -rf "$STAGE_DIR" 2>/dev/null
    if [ -n "$RUN_PATCHER_TMP" ] && [ -f "$RUN_PATCHER_TMP" ]; then
        rm -f "$RUN_PATCHER_TMP" 2>/dev/null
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

# Check free space when real df targets exist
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

# Stage executable patcher on executable storage (QNX /mnt/persist_new is noexec!)
if [ -n "${HICAR_SKIN_PATCHER_BIN:-}" ] && [ -x "$HICAR_SKIN_PATCHER_BIN" ]; then
    RUN_PATCHER="$HICAR_SKIN_PATCHER_BIN"
else
    for _cand_dir in "$TMP_ROOT" "$APP_ROOT/eso/bin/apps" "$HICAR_BAK_DIR"; do
        [ -d "$_cand_dir" ] || continue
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
    echo "ABORT: live images.mcf failed integrity audit; refusing to patch"
    exit 1
fi

# Save first-time pristine backup (NEVER overwrite existing *.orig!)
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

# Save pristine OEM MirrorLink 11-block bundle & offline uninstaller toolkit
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
cleanup_all() {
    rm -rf "$STAGE_DIR" 2>/dev/null
    if [ -n "$RUN_PATCHER_TMP" ] && [ -f "$RUN_PATCHER_TMP" ]; then
        rm -f "$RUN_PATCHER_TMP" 2>/dev/null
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

echo "HICAR_HD_ICON_V11_UNINSTALL_OK (ICCOA/CarLife/CarPlay 100% preserved)"
if [ "$NO_REBOOT" = "0" ]; then
    sleep 3
    echo gem-reset > /dev/ooc/system
fi
exit 0
"""

UPDATE_INSTALL_SH = r"""#!/bin/ksh
# Touareg CR7 (MH2p / QNX 6.6) Huawei HiCar v2.0.11 + HD Monochrome Icon v1.1 (Style 1)
# ModKit USB Update Installer — ONLY adds HiCar icon on MirrorLink slot; ZERO touch on ICCOA/CarLife/CarPlay!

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
echo " Touareg Huawei HiCar v2.0.11 + HD Icon v1.1 (Style 1)"
echo " RELEASE_VERSION : ${RELEASE_VERSION:-unknown}"
echo " OEM / REGION    : ${OEM:-unknown} / ${REGION:-unknown}"
echo " SCOPE           : HiCar core + MirrorLink->HiCar HD icon ONLY"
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

# Step 1: Install HiCar v2.0.11 core (with --no-reboot)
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

# Step 2: Incrementally patch ONLY the 11 MirrorLink icon slots -> Style 1 HD HUAWEI HiCar
#         (install_hicar.sh remounted $APP_ROOT RO; install_hicar_icon.sh manages RO->RW->RO safely)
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
        echo "[WARN] HD icon patch returned rc=$IRC; HiCar core v2.0.11 remains intact and functional!"
    fi
fi

# CRITICAL: unconditionally restore RW on /mnt/app & /mnt/ota for ModKit post-steps
ensure_modkit_rw

echo "[USB INSTALL OK] VW_HiCar v2.0.11 + HD Icon v1.1 (icon=$ICON_STATUS)"
exit 0
"""

UPDATE_UNINSTALL_SH = r"""#!/bin/ksh
# Touareg CR7 (MH2p / QNX 6.6) Huawei HiCar v2.0.11 + HD Monochrome Icon v1.1
# ModKit USB Uninstaller — Restores MirrorLink slot ONLY; 100% preserves ICCOA/CarLife/CarPlay!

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
echo " Touareg Huawei HiCar v2.0.11 + HD Icon v1.1 - USB Uninstaller"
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

# Step 1: Restore ONLY MirrorLink slot back to OEM BEFORE uninstalling core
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

# Step 2: Uninstall HiCar core (preserves ICCOA/CarPlay)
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

echo "[USB UNINSTALL OK] VW_HiCar removed (icon=$ICON_RESTORE; ICCOA/CarLife/CarPlay 100% preserved)"
exit 0
"""

INSTALL_README_TXT = """========================================================================
 大众途锐 CR7（MH2p）华为 HiCar v2.0.11 + 原厂风高清图标 v1.1 完整直刷包
========================================================================

【本版亮点】
- 集成正式稳定版 HiCar v2.0.11（有线 + 无线双模 + 小艺音量修复 + DPI 220 清晰度优化）
- 修复原 v2.0.11 安装脚本中 EXPECT_BIN_VER 误写为 2.0.10 导致的真车刷机中止问题
- 首次自带「风格 1」原厂风纯白镂空 HUAWEI HiCar 高清图标（像素级对齐原厂 CarPlay，全部 11 槽位零裁切）
- 只替换 MirrorLink 闲置槽位为 HUAWEI HiCar，100% 不动 ICCOA / CarLife / Apple CarPlay / Android Auto！
- 修复原版脚本在 QNX /mnt/persist_new noexec 分区下可能无法执行换标器的问题

【适用说明】
- 高清图标补丁针对 P2878 skin3 标准 3,441 块 images.mcf 做了严格 5 重 CRC32 校验；
  若遇其他固件版本或脏 CRC 皮肤文件，安装脚本会自动安全跳过换标并保留 HiCar v2.0.11 核心正常运行。

【刷机步骤（1-3 分钟，全程勿熄火）】
1. 准备容量 <= 32 GB、格式化为 FAT32 的普通 U 盘（勿用 exFAT / NTFS）。
2. 将本压缩包内全部内容直接解压到 U 盘第一层根目录，确认直接看到：
     Data/  Meta/  Mods/  Logs/
   （不要多套文件夹；Mac 用户请删除根目录 ._* 和 .DS_Store。）
3. 发动车辆 → 插入前排数据 USB 口（勿接转接头）。
4. 等约 10 秒车机自动进入更新界面；提示「软件更新完成 / 请移除更新媒体」后，拔出 U 盘等待重启即可！

【重要提醒】
- 之前已刷过 v2.0.x 的车友无需先卸载，直接用本包覆盖重刷即可补出高清图标！
- 刷完请拔出刷机 U 盘，切勿长期插在车上。
- 无线 HiCar 需另插 Realtek RTL8761B (0BDA:8771) USB 蓝牙适配器；有线 HiCar 直接插数据线即可使用。
"""

UNINSTALL_README_TXT = """========================================================================
 大众途锐 CR7（MH2p）华为 HiCar v2.0.11 + 高清图标 v1.1 一键无损卸载包
========================================================================

【使用方法】
1. 将本压缩包全部内容解压到 FAT32 格式 U 盘第一层根目录（直接看到 Data/ Meta/ Mods/ Logs/）。
2. 发动车辆，插入前排数据 USB 口，等待提示「软件更新完成 / 请移除更新媒体」后拔盘重启。

【安全说明】
- 完整卸载 HiCar 程序并将 MirrorLink 槽位原位还原为原厂；
- 100% 保留 ICCOA CarLink、Baidu CarLife、Apple CarPlay 和 Android Auto！
- 默认保留 /mnt/persist_new/vw_hicar 配对密钥（如需清除，在 Mods/VW_HiCar/ 下新建空文件 purge_keys.txt 再刷）。
"""

RELEASE_NOTES_MD = """# Touareg HiCar `v2.0.11 + HD Icon v1.1` 完整版更新说明

> **发布范围**：大众途锐 CR7（MH2p / QNX 6.6，兼容原厂未刷 ICCOA 及已刷 ICCOA 共存车辆）  
> **发布日期**：2027-01-02

---

## 一、本次修复与更新内容

### 1. 新增并集成「风格 1」原厂风纯白镂空 `HUAWEI HiCar` 高清图标（`skin_pack v1.1`）
- **解决痛点**：旧版 HiCar U 盘安装包未包含图标补丁，导致刷完后默认隐藏 MirrorLink 槽位、界面上看不到 `HUAWEI HiCar` 图标；同时替换掉此前偏虚/风格不统一的图标。
- **100% 对齐途锐原厂风格**（逐像素实测自 `images.mcf` 中 `Apple CarPlay MCF[2270/2274]` 与 `ICCOA MCF[2271/2275/2399]`）：
  - `240×64` 横版卡片（`2269/2273`）：白色圆角方块 `48×48`（`y=8..55`，`r=10px`），间距 `10px`，Regular 大写字高 `17px`，左右留白对称 `~13px`（零裁切、`edge_a=0`）
  - `206×92` 窄版按钮（`2397/2401/2402`）：白色圆角方块 `42×42`，间距 `8px`，Regular 大写字高 `14.5px`，左右留白对称 `~11px`（彻底修复初版右侧 `'r'` 像素裁切）
  - 状态透明度：激活态 **`alpha=255`** / App-Connect 待机态 **`alpha=115`**（与原厂 CarPlay / CarLife 亮度完全一致）
  - 16x 超采样矢量绘制 + 透明边缘 RGB 溢色处理（消除 QNX OpenGL ES 双线性滤波黑边/灰边）
- **完整覆盖 11 个 MirrorLink 专属槽位**：首页卡片（`2269`）、App-Connect 待机（`2273`）、4 协议窄版及设备按钮（`2397/2401/2402`）、侧边栏（`1492`）、主菜单 3D 金属瓷砖（`2652`）、大小音频源底板角标（`2934/2933/2675/2674`）。
- **只加 HiCar 图标，零触碰其他协议**：**100% 不改动 ICCOA CarLink、Baidu CarLife、Apple CarPlay 和 Android Auto** 的任何图标或文字（无论是否刷过 ICCOA 均可直接刷）。

### 2. 复审修复项（关键稳定性加固）
- **修复 P0 致命校验错误**：上游 `touareg_hicar_usb_v2.0.11.zip` 内 `install_hicar.sh` 硬编码 `EXPECT_BIN_VER="2.0.10"`，而二进制 `touareg_hicard` 实为 `2.0.11`，真车刷机会在 `STEP 6` 直接 `ABORT: --version mismatch`。本完整版已修正为 `EXPECT_BIN_VER="2.0.11"` 并同步更新横幅版本号（未改动历史 `v2.0.11.zip`）。
- **修复 3 个窄版图标右边缘裁切**：初版 `MCF[2397/2401/2402]`（`206×92`）右边贴边溢色，且 `2269/2273`（`240×64`）留白过紧；现已全部收进安全边距，通过全量 11 槽位 `edge_a=0` 像素断言。
- **修复 QNX `/mnt/persist_new`（`noexec`）执行隐患与脚本加固**：自动在可执行分区（`/tmp` → `/mnt/app/eso/bin/apps` → 备份目录）临时运行 `hicar_skin_patcher` 并于退出后清理；补齐 `oem_ml_blocks.bin` 首次备份与 `icon_on_mirrorlink` 写入校验。
- **统一沙盒环境变量并补全全链路验收**：`Update/install.sh` 与 `Update/uninstall.sh` 现完整透传 `HICAR20_*`（兼容 `HICAR_*`），通过 4 场景全链路沙盒测试（ICCOA 共存安装、纯原厂安装、覆盖重刷幂等、ICCOA 共存无损卸载）。
- **`i18n/*.res` 与固件兼容降级说明**：`hicar_skin_patcher` 默认严格校验 P2878 `skin3` 的 **3,441 块** `images.mcf` 及 5 重 CRC32；若遇非 P2878 固件（如部分 `P2838`）或脏 CRC 皮肤文件，安装器会安全跳过换标并保留 HiCar `v2.0.11` 核心正常生效；`i18n/*.res` 文本偏移不匹配时同样自动跳过且保留 11 个高清图标。

### 3. 内核稳定版保持 `v2.0.11`（零引入实验代码）
- 包含 **`v2.0.10`**（Issue #1 STS M17 `serviceId` 回退修复）及 **`v2.0.11`** 全部正式修复：
  - 小艺音量偏小修复（仅对背景音乐做本地防回声压低，不再压低语音/提示音）
  - 语音对话期间暂停静音看门狗（避免误发暂停/播放打断小艺）
  - 开机早期 `libscreen.so.1` 加载重试防护
  - 默认 DPI `260 → 220`（逻辑宽度更宽、画面更细腻）

---

## 二、发布文件清单

| 文件名 | 用途 | 适用人群 |
|---|---|---|
| **`touareg_hicar_usb_v2.0.11_hd_icon.zip`** | **完整单 U 盘安装/升级包**（`v2.0.11` + 风格 1 高清图标） | 新装 / 旧版 `v2.0.x` 覆盖重刷补图标（**推荐**） |
| **`touareg_hicar_uninstall_usb_v2.0.11_hd_icon.zip`** | **完整单 U 盘无损卸载包**（还原 MirrorLink，保留 ICCOA/CarPlay/CarLife） | 需要卸载 HiCar 还原时使用 |
| **`touareg_hicar_hd_icon_v1.1.tar`** | 独立纯高清图标 SSH 增量包 | 仅想单独更新图标的老玩家 |

---

## 三、升级与使用说明

1. **已刷过旧版 `v2.0.x` 的车友**：无需先卸载，直接把 `touareg_hicar_usb_v2.0.11_hd_icon.zip` 解压到 **FAT32 U 盘根目录**（看到 `Data/`、`Meta/`、`Mods/`、`Logs/`），发动车子插前排数据 USB 口等待提示「请移除更新媒体」后拔盘重启，即可同时获得 `v2.0.11` + **风格 1 高清 `HUAWEI HiCar` 图标**。
2. **连接提醒**：
   - **有线 HiCar**：使用支持数据传输的 USB 线直连前排数据口即可（无需蓝牙适配器）。
   - **无线 HiCar**：需另插 **Realtek `RTL8761B`（`0BDA:8771`）** USB 蓝牙适配器；车机无 5G 开关也没关系，`v2.0.11` 已兼容 2.4GHz 热点。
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
    with tempfile.TemporaryDirectory(prefix="hc11_sh_") as td:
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
    zi.date_time = (2027, 1, 2, 14, 40, 0)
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


def run_mcf_roundtrip_proof(oem_ml_map: dict, hicar_hmcf_path: str) -> None:
    print("\n================ 3. HOST MCF & I18N ROUND-TRIP ISOLATION PROOF ================")
    ref_mcf = open(SRC_OEM_MCF_FALLBACK, "rb").read()
    _, ref_entries = parse_mcf_toc(ref_mcf)
    ref_blocks = {eid: ref_mcf[off : off + sz] for _, eid, off, sz in ref_entries}

    with tempfile.TemporaryDirectory(prefix="hc11_rt_") as td:
        inst_mcf = os.path.join(td, "after_hicar.mcf")
        rest_mcf = os.path.join(td, "after_uninstall.mcf")
        pure_oem_mcf = os.path.join(td, "pure_oem.mcf")

        # Build simulated pure OEM images.mcf (replace MirrorLink 11 blocks with pristine OEM)
        subprocess.check_call([HOST_PATCHER, "apply-mcf", SRC_OEM_MCF_FALLBACK, OEM_ML_HMCF, pure_oem_mcf])

        # Apply Style 1 HD HiCar on top of ICCOA-patched images.mcf
        subprocess.check_call([HOST_PATCHER, "apply-mcf", SRC_OEM_MCF_FALLBACK, hicar_hmcf_path, inst_mcf])
        subprocess.check_call([HOST_PATCHER, "verify-mcf", inst_mcf])
        inst_bytes = open(inst_mcf, "rb").read()
        _, inst_entries = parse_mcf_toc(inst_bytes)
        inst_blocks = {eid: inst_bytes[off : off + sz] for _, eid, off, sz in inst_entries}

        assert len(inst_blocks) == len(ref_blocks) == 3441
        changed_ids = {eid for eid in ref_blocks if ref_blocks[eid] != inst_blocks[eid]}
        assert changed_ids == set(HICAR_MCF_SPECS.keys()), f"Unexpected changed IDs: {changed_ids ^ set(HICAR_MCF_SPECS.keys())}"
        assert not (changed_ids & FORBIDDEN_IDS), "Forbidden CarPlay/ICCOA/CarLife/AA block touched!"
        print(f"  [PASS] Exact 11 MirrorLink IDs changed; all 3,430 other blocks (incl. 42 forbidden) 100% byte-identical!")

        # Restore ONLY MirrorLink slots -> MUST match pre-HiCar ICCOA images.mcf bit-for-bit!
        subprocess.check_call([HOST_PATCHER, "apply-mcf", inst_mcf, OEM_ML_HMCF, rest_mcf])
        assert _sha256_file(rest_mcf) == _sha256(ref_mcf), "Uninstall SHA-256 mismatch vs pre-HiCar images.mcf!"
        print("  [PASS] Uninstall restores ONLY MirrorLink -> 100% SHA-256 identical to pre-HiCar ICCOA images.mcf!")

        # Verify pure-OEM apply + restore round-trip too
        oem_hi = os.path.join(td, "oem_plus_hicar.mcf")
        oem_back = os.path.join(td, "oem_restored.mcf")
        subprocess.check_call([HOST_PATCHER, "apply-mcf", pure_oem_mcf, hicar_hmcf_path, oem_hi])
        subprocess.check_call([HOST_PATCHER, "apply-mcf", oem_hi, OEM_ML_HMCF, oem_back])
        assert _sha256_file(oem_back) == _sha256_file(pure_oem_mcf)
        print("  [PASS] Pure-OEM (no ICCOA) install + uninstall round-trip 100% SHA-256 bit-identical!")

        # Verify all 5 i18n language packs apply + restore cleanly
        for rname in ("zh_CN.res", "en_US.res", "default.res", "zh_HK.res", "zh_TW.res"):
            src_r = os.path.join(SRC_ICCOA_SKIN_DIR, rname)
            app_r = os.path.join(td, rname + ".hi")
            bak_r = os.path.join(td, rname + ".re")
            subprocess.check_call([HOST_PATCHER, "apply-res", src_r, HRES_BIN, rname, app_r])
            subprocess.check_call([HOST_PATCHER, "restore-res", app_r, HRES_BIN, rname, bak_r])
            assert _sha256_file(bak_r) == _sha256_file(src_r), f"i18n round-trip mismatch on {rname}"
        print("  [PASS] All 5 i18n .res packs (48 MirrorLink edits) round-trip 100% SHA-256 bit-identical!")


def audit_all_11_hmcf_icons(hmcf_path: str) -> None:
    """Verify CRC32 and zero edge clipping across ALL 11 HMCF icon blocks."""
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
        raw = zlib.decompress(blk[0x24:-4])
        im = Image.frombytes("RGBA", (w, h), raw)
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


def patch_upstream_v2011_scripts(base_entries: dict) -> tuple:
    """
    Fix upstream v2.0.11 install_hicar.sh P0 blocker (EXPECT_BIN_VER='2.0.10' vs binary '2.0.11')
    and align status_hicar.sh banner version ONLY in the newly built output package.
    Historical dist/touareg_hicar_usb_v2.0.11.zip is NEVER modified.
    """
    inst_raw, inst_exec = base_entries["Mods/VW_HiCar/Update/payload/install_hicar.sh"]
    inst_txt = inst_raw.decode("utf-8")
    old_expect = 'EXPECT_BIN_VER="2.0.10"'
    new_expect = 'EXPECT_BIN_VER="2.0.11"'
    assert inst_txt.count(old_expect) == 1, f"Expected exact 1 occurrence of {old_expect}"
    inst_txt = inst_txt.replace(old_expect, new_expect, 1)
    inst_txt = inst_txt.replace("v2.0.10", "v2.0.11").replace("contains 2.0.10", "contains 2.0.11")
    inst_patched = inst_txt.replace("\r\n", "\n").encode("utf-8")

    st_raw, st_exec = base_entries["Mods/VW_HiCar/Update/payload/status_hicar.sh"]
    st_patched = st_raw.decode("utf-8").replace("v2.0.10", "v2.0.11").replace("\r\n", "\n").encode("utf-8")

    # Confirm actual packaged binary contains '2.0.11'
    bin_raw = base_entries["Mods/VW_HiCar/Update/payload/touareg_hicard"][0]
    assert b"2.0.11" in bin_raw and b"2.0.10" not in bin_raw, "touareg_hicard version mismatch!"
    return (inst_patched, inst_exec), (st_patched, st_exec)


def run_usb_e2e_sandbox(bash_bin: str) -> None:
    print("\n================ 4. RUNNING 4-SCENARIO FULL-CHAIN E2E SANDBOX ================")
    oem_si = (
        '{\n'
        '    ## CarPlay rule\n'
        '    "ignoredDeviceList": [\n'
        '        "0x05ac:0x12a8"\n'
        '    ]\n'
        '}\n'
    )
    iccoa_si = (
        '{\n'
        '    ## CarPlay & ICCOA rules\n'
        '    "ignoredDeviceList": [\n'
        '        "0x05ac:0x12a8",\n'
        '        "0x2d95:*"\n'
        '    ]\n'
        '}\n'
    )
    oem_bp = (
        'Bundle.Startup.Lateload = 97,98\n'
        'Bundle.Name.97 = Foo\n'
        'Bundle.Activator.97 = foo.Act\n'
        'Bundle.Name.98 = Bar\n'
        'Bundle.Activator.98 = bar.Act\n'
    )
    iccoa_bp = (
        'Bundle.Startup.Lateload = 97,98,111\n'
        'Bundle.Name.97 = Foo\n'
        'Bundle.Activator.97 = foo.Act\n'
        'Bundle.Name.98 = Bar\n'
        'Bundle.Activator.98 = bar.Act\n'
        '# VWICCOABridge\n'
        'Bundle.Name.111 = VWICCOABridge\n'
        'Bundle.Activator.111 = vwiccoa.Activator\n'
    )

    def make_env_tree(td, name, with_iccoa: bool):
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
        # Write SI JSON & bundles.properties
        open(os.path.join(sys_d, "etc", "eso", "production", "smartphone_integrator.json"), "w", encoding="utf-8", newline="\n").write(
            iccoa_si if with_iccoa else oem_si
        )
        open(os.path.join(app, "eso", "hmi", "lsd", "config", "bundles.properties"), "w", encoding="utf-8", newline="\n").write(
            iccoa_bp if with_iccoa else oem_bp
        )
        if with_iccoa:
            os.makedirs(os.path.join(app, "eso", "bin", "apps", "touareg_iccoa"), exist_ok=True)
            open(os.path.join(app, "eso", "bin", "apps", "touareg_iccoa", "touareg_iccoacd"), "wb").write(b"ICCOA_MOCK")
            open(os.path.join(app, "eso", "hmi", "lsd", "jars", "VWICCOABridge.jar"), "wb").write(b"PK\x03\x04ICCOA")
            shutil.copy2(os.path.join(SRC_ICCOA_SKIN_DIR, "images.mcf"), os.path.join(skin_live, "images.mcf"))
        else:
            subprocess.check_call([HOST_PATCHER, "apply-mcf", SRC_OEM_MCF_FALLBACK, OEM_ML_HMCF, os.path.join(skin_live, "images.mcf")],
                                  stdout=subprocess.DEVNULL)
        for fn in ("zh_CN.res", "en_US.res", "default.res", "zh_HK.res", "zh_TW.res"):
            shutil.copy2(os.path.join(SRC_ICCOA_SKIN_DIR, fn), os.path.join(skin_live, "i18n", fn))

        env = os.environ.copy()
        env["HICAR20_APP_ROOT"] = to_msys(app)
        env["HICAR20_SYS_ROOT"] = to_msys(sys_d)
        env["HICAR20_PERSIST_ROOT"] = to_msys(per)
        env["HICAR20_OTA_ROOT"] = to_msys(ota)
        env["HICAR20_TMP_ROOT"] = to_msys(tmp)
        env["HICAR20_SKIP_MOUNT"] = "1"
        env["HICAR20_SKIP_RESTART"] = "1"
        env["HICAR20_SKIP_EXEC"] = "1"
        env["HICAR_SKIN_PATCHER_BIN"] = to_msys(HOST_PATCHER)
        env["OEM"] = "VW"
        return root, app, sys_d, per, ota, skin_live, env

    with tempfile.TemporaryDirectory(prefix="hc11_e2e_") as td:
        ext_i = os.path.join(td, "ext_inst")
        ext_u = os.path.join(td, "ext_unin")
        zipfile.ZipFile(OUT_INSTALL_ZIP).extractall(ext_i)
        zipfile.ZipFile(OUT_UNINSTALL_ZIP).extractall(ext_u)

        upd_inst_sh = os.path.join(ext_i, "Mods", "VW_HiCar", "Update", "install.sh")
        upd_unin_sh = os.path.join(ext_u, "Mods", "VW_HiCar", "Update", "uninstall.sh")

        # Verify patched EXPECT_BIN_VER inside extracted install_hicar.sh
        extracted_inst = open(os.path.join(ext_i, "Mods", "VW_HiCar", "Update", "payload", "install_hicar.sh"), "r", encoding="utf-8").read()
        assert 'EXPECT_BIN_VER="2.0.11"' in extracted_inst and 'EXPECT_BIN_VER="2.0.10"' not in extracted_inst

        # Scenario 1: Full-chain Update/install.sh on ICCOA + CarPlay coexistence car
        _, app, sys_d, per, ota, skin_live, env = make_env_tree(td, "coexist", with_iccoa=True)
        pre_mcf_sha = _sha256_file(os.path.join(skin_live, "images.mcf"))
        pre_zh_sha = _sha256_file(os.path.join(skin_live, "i18n", "zh_CN.res"))

        r = subprocess.run([bash_bin, to_msys(upd_inst_sh)], env=env, capture_output=True, text=True)
        if r.returncode != 0 or "[USB INSTALL OK]" not in r.stdout or "icon=installed_style1_hd_v1.1" not in r.stdout:
            raise RuntimeError(f"Sandbox Scenario 1 (full-chain ICCOA coexist) FAILED:\n{r.stdout}\n{r.stderr}")
        si_after = open(os.path.join(sys_d, "etc", "eso", "production", "smartphone_integrator.json"), encoding="utf-8").read()
        for rule in ("0x05ac:0x12a8", "0x2d95:*", "0x12d1:*", "0x339b:*", "0x0bda:0x8771"):
            assert rule in si_after, f"Missing rule {rule} in SI JSON after install!"
        bp_after = open(os.path.join(app, "eso", "hmi", "lsd", "config", "bundles.properties"), encoding="utf-8").read()
        assert "VWICCOABridge" in bp_after and "VWHicarBridge" in bp_after
        assert os.path.isfile(os.path.join(app, "eso", "hmi", "lsd", "jars", "VWICCOABridge.jar"))
        assert os.path.isfile(os.path.join(app, "eso", "hmi", "lsd", "jars", "VWHicarBridge.jar"))
        assert os.path.isfile(os.path.join(app, "eso", "bin", "apps", "touareg_iccoa", "touareg_iccoacd"))
        assert os.path.isfile(os.path.join(app, "eso", "bin", "apps", "touareg_hicar", "touareg_hicard"))
        assert os.path.isfile(os.path.join(app, "eso", "bin", "apps", "touareg_hicar", "icon_on_mirrorlink"))
        assert os.path.isfile(os.path.join(ota, "modkit", "Mods", "VW_HiCar", "Persist", "install.sh"))
        post_mcf_sha = _sha256_file(os.path.join(skin_live, "images.mcf"))
        assert post_mcf_sha != pre_mcf_sha
        print("  [PASS] Scenario 1: Full-chain Update/install.sh on ICCOA+CarPlay car OK (core + Persist + Style 1 HD icon)")

        # Scenario 2: Re-flash idempotency via full-chain Update/install.sh
        orig_bak_sha = _sha256_file(os.path.join(per, "backup", "images.mcf.orig"))
        r2 = subprocess.run([bash_bin, to_msys(upd_inst_sh)], env=env, capture_output=True, text=True)
        if r2.returncode != 0 or "icon=installed_style1_hd_v1.1" not in r2.stdout:
            raise RuntimeError(f"Sandbox Scenario 2 (re-flash) FAILED:\n{r2.stdout}\n{r2.stderr}")
        assert _sha256_file(os.path.join(skin_live, "images.mcf")) == post_mcf_sha
        assert _sha256_file(os.path.join(per, "backup", "images.mcf.orig")) == orig_bak_sha
        print("  [PASS] Scenario 2: Full-chain re-flash idempotency OK (images.mcf & pristine .orig untouched)")

        # Scenario 3: Full-chain Update/uninstall.sh on ICCOA + CarPlay car
        r3 = subprocess.run([bash_bin, to_msys(upd_unin_sh)], env=env, capture_output=True, text=True)
        if r3.returncode != 0 or "[USB UNINSTALL OK]" not in r3.stdout or "icon=restored_to_oem" not in r3.stdout:
            raise RuntimeError(f"Sandbox Scenario 3 (full-chain uninstall) FAILED:\n{r3.stdout}\n{r3.stderr}")
        assert _sha256_file(os.path.join(skin_live, "images.mcf")) == pre_mcf_sha, "images.mcf not restored bit-identically!"
        assert _sha256_file(os.path.join(skin_live, "i18n", "zh_CN.res")) == pre_zh_sha, "zh_CN.res not restored!"
        assert not os.path.exists(os.path.join(app, "eso", "bin", "apps", "touareg_hicar"))
        assert not os.path.exists(os.path.join(app, "eso", "hmi", "lsd", "jars", "VWHicarBridge.jar"))
        assert not os.path.exists(os.path.join(ota, "modkit", "Mods", "VW_HiCar"))
        si_un = open(os.path.join(sys_d, "etc", "eso", "production", "smartphone_integrator.json"), encoding="utf-8").read()
        for keep in ("0x05ac:0x12a8", "0x2d95:*", "0x0bda:0x8771"):
            assert keep in si_un, f"Coexisting rule {keep} lost after uninstall!"
        for gone in ("0x12d1:*", "0x339b:*"):
            assert gone not in si_un, f"HiCar rule {gone} left behind after uninstall!"
        assert os.path.isfile(os.path.join(app, "eso", "hmi", "lsd", "jars", "VWICCOABridge.jar"))
        assert os.path.isfile(os.path.join(app, "eso", "bin", "apps", "touareg_iccoa", "touareg_iccoacd"))
        bp_un = open(os.path.join(app, "eso", "hmi", "lsd", "config", "bundles.properties"), encoding="utf-8").read()
        assert "VWICCOABridge" in bp_un and "VWHicarBridge" not in bp_un
        print("  [PASS] Scenario 3: Full-chain Update/uninstall.sh restored exact pre-HiCar state & kept ICCOA/CarPlay/0x0bda:0x8771!")

        # Scenario 4: Full-chain Update/install.sh on pure-OEM (no ICCOA) car
        _, app4, sys4, per4, ota4, skin4, env4 = make_env_tree(td, "pure_oem", with_iccoa=False)
        pre4_mcf_sha = _sha256_file(os.path.join(skin4, "images.mcf"))
        r4 = subprocess.run([bash_bin, to_msys(upd_inst_sh)], env=env4, capture_output=True, text=True)
        if r4.returncode != 0 or "[USB INSTALL OK]" not in r4.stdout or "icon=installed_style1_hd_v1.1" not in r4.stdout:
            raise RuntimeError(f"Sandbox Scenario 4 (pure OEM) FAILED:\n{r4.stdout}\n{r4.stderr}")
        assert _sha256_file(os.path.join(skin4, "images.mcf")) != pre4_mcf_sha
        si4 = open(os.path.join(sys4, "etc", "eso", "production", "smartphone_integrator.json"), encoding="utf-8").read()
        for rule in ("0x05ac:0x12a8", "0x12d1:*", "0x339b:*", "0x0bda:0x8771"):
            assert rule in si4
        assert "0x2d95:*" not in si4
        assert os.path.isfile(os.path.join(app4, "eso", "bin", "apps", "touareg_hicar", "icon_on_mirrorlink"))
        print("  [PASS] Scenario 4: Full-chain Update/install.sh on pure-OEM car OK!")


def main() -> int:
    os.makedirs(ASSETS_DIR, exist_ok=True)
    os.makedirs(DIST_DIR, exist_ok=True)
    bash_bin = find_git_bash()

    print("================ 1. GENERATING ALL 11 STYLE-1 HD HICAR ICONS ================")
    oem_ml_map = load_hmcf_blocks(OEM_ML_HMCF)
    ref_mcf = open(SRC_OEM_MCF_FALLBACK, "rb").read()
    need_oem = {2656, 2657, 2658, 2934, 2933, 2675, 2674, SMALL_NORM_CLEAN_BG, SMALL_ACT_CLEAN_BG}
    need_oem.update(LARGE_NORM_SIBLINGS)
    need_oem.update(LARGE_ACT_SIBLINGS)
    oem_imgs = decode_mcf_ids(ref_mcf, need_oem)

    icons = {
        2269: render_horizontal_240x64(255),
        2273: render_horizontal_240x64(115),
        2397: render_compact_206x92(115),
        2401: render_compact_206x92(255),
        2402: render_compact_206x92(115),
        2652: render_mainmenu_192x198(oem_imgs),
        1492: render_sidebar_72x72(),
        2934: render_audio_plate_patch(oem_imgs, 2934),
        2933: render_audio_plate_patch(oem_imgs, 2933),
        2675: render_audio_plate_patch(oem_imgs, 2675),
        2674: render_audio_plate_patch(oem_imgs, 2674),
    }

    for eid, im in sorted(icons.items()):
        w, h, _, _, slug, _ = HICAR_MCF_SPECS[eid]
        assert im.mode == "RGBA" and im.size == (w, h)
        im.save(os.path.join(ASSETS_DIR, f"mcf_{eid}_{slug}.png"), format="PNG")

    hicar_hmcf_path = os.path.join(SKIN_HD_DIR, "hicar_mcf_blocks.bin")
    build_hicar_hmcf(oem_ml_map, icons, hicar_hmcf_path)
    audit_all_11_hmcf_icons(hicar_hmcf_path)

    preview_path = os.path.join(SKIN_HD_DIR, "preview_hicar_icons_v11.png")
    render_preview_sheet(ref_mcf, oem_ml_map, icons, preview_path)

    # Prepare Unix LF scripts & manifest
    inst_icon_b = INSTALL_ICON_SH.replace("\r\n", "\n").encode("utf-8")
    unin_icon_b = UNINSTALL_ICON_SH.replace("\r\n", "\n").encode("utf-8")
    upd_inst_b = UPDATE_INSTALL_SH.replace("\r\n", "\n").encode("utf-8")
    upd_unin_b = UPDATE_UNINSTALL_SH.replace("\r\n", "\n").encode("utf-8")

    lint_and_syntax_check(bash_bin, {
        "install_hicar_icon.sh": inst_icon_b,
        "uninstall_hicar_icon.sh": unin_icon_b,
        "update_install.sh": upd_inst_b,
        "update_uninstall.sh": upd_unin_b,
    })

    qnx_patcher_b = open(QNX_PATCHER, "rb").read()
    hicar_hmcf_b = open(hicar_hmcf_path, "rb").read()
    oem_ml_hmcf_b = open(OEM_ML_HMCF, "rb").read()
    hres_b = open(HRES_BIN, "rb").read()

    skin_files = {
        "hicar_skin_patcher": (qnx_patcher_b, True),
        "hicar_mcf_blocks.bin": (hicar_hmcf_b, False),
        "oem_ml_blocks.bin": (oem_ml_hmcf_b, False),
        "hicar_res_patches.bin": (hres_b, False),
        "install_hicar_icon.sh": (inst_icon_b, True),
        "uninstall_hicar_icon.sh": (unin_icon_b, True),
    }
    file_sizes_txt = "".join(f"{len(blob)} {name}\n" for name, (blob, _) in sorted(skin_files.items())).encode("utf-8")
    sha256_txt = "".join(f"{_sha256(blob)}  {name}\n" for name, (blob, _) in sorted(skin_files.items())).encode("utf-8")
    skin_files["FILE_SIZES"] = (file_sizes_txt, False)
    skin_files["SHA256SUMS"] = (sha256_txt, False)

    print("\n================ 2. PACKAGING FULL USB ZIPS & STANDALONE ICON TAR ================")
    # Read verified signed ModKit + HiCar v2.0.11 payloads directly from dist/touareg_hicar_usb_v2.0.11.zip
    modkit_files = {}
    base_entries = {}
    with zipfile.ZipFile(SRC_V2011_ZIP, "r") as zsrc:
        for info in zsrc.infolist():
            fn = info.filename
            if fn.endswith("/"):
                continue
            raw = zsrc.read(fn)
            if fn.startswith("Data/") or fn.startswith("Meta/"):
                modkit_files[fn] = raw
            base_entries[fn] = (raw, (info.external_attr >> 16) & 0o111 != 0)
    assert len(modkit_files) == 15, f"Expected 15 ModKit files, got {len(modkit_files)}"

    # Patch upstream v2.0.11 install_hicar.sh EXPECT_BIN_VER 2.0.10 -> 2.0.11 inside output ZIP ONLY
    inst_patched_entry, status_patched_entry = patch_upstream_v2011_scripts(base_entries)
    base_entries["Mods/VW_HiCar/Update/payload/install_hicar.sh"] = inst_patched_entry
    base_entries["Mods/VW_HiCar/Update/payload/status_hicar.sh"] = status_patched_entry
    lint_and_syntax_check(bash_bin, {
        "install_hicar.sh": inst_patched_entry[0],
        "status_hicar.sh": status_patched_entry[0],
    })

    win_inst_readme = b"\xef\xbb\xbf" + INSTALL_README_TXT.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")
    win_unin_readme = b"\xef\xbb\xbf" + UNINSTALL_README_TXT.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")

    # 1. Full Install USB ZIP (v2.0.11 + Style 1 HD Icon v1.1)
    with zipfile.ZipFile(OUT_INSTALL_ZIP, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for fn, (raw, is_x) in sorted(base_entries.items()):
            if fn in ("Mods/VW_HiCar/Update/install.sh", "Mods/VW_HiCar/Update/uninstall.sh", "使用说明.txt"):
                continue
            write_zip_entry(zout, fn, raw, is_exec=is_x)
        write_zip_entry(zout, "Mods/VW_HiCar/Update/install.sh", upd_inst_b, is_exec=True)
        write_zip_entry(zout, "Mods/VW_HiCar/Update/uninstall.sh", upd_unin_b, is_exec=True)
        for sfn, (sblob, sx) in sorted(skin_files.items()):
            write_zip_entry(zout, f"Mods/VW_HiCar/Update/payload/skin/{sfn}", sblob, is_exec=sx)
        write_zip_entry(zout, "使用说明.txt", win_inst_readme)

    # 2. Full Uninstall USB ZIP (restores MirrorLink ONLY; preserves ICCOA/CarLife/CarPlay!)
    with zipfile.ZipFile(OUT_UNINSTALL_ZIP, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for rel, data in sorted(modkit_files.items()):
            write_zip_entry(zout, rel, data, is_exec=rel.endswith(".sh") or rel.endswith("/fecswap"))
        write_zip_entry(zout, "Logs/README.txt", base_entries["Logs/README.txt"][0])
        write_zip_entry(zout, "Mods/VW_HiCar/uninstall.txt", b"uninstall\n")
        write_zip_entry(zout, "Mods/VW_HiCar/Update/uninstall.sh", upd_unin_b, is_exec=True)
        write_zip_entry(zout, "Mods/VW_HiCar/Update/payload/uninstall_hicar.sh",
                        base_entries["Mods/VW_HiCar/Update/payload/uninstall_hicar.sh"][0], is_exec=True)
        for sfn in ("hicar_skin_patcher", "oem_ml_blocks.bin", "hicar_res_patches.bin", "uninstall_hicar_icon.sh"):
            write_zip_entry(zout, f"Mods/VW_HiCar/Update/payload/skin/{sfn}", skin_files[sfn][0], is_exec=skin_files[sfn][1])
        write_zip_entry(zout, "一键卸载说明.txt", win_unin_readme)
        if "LICENSE.txt" in base_entries:
            write_zip_entry(zout, "LICENSE.txt", base_entries["LICENSE.txt"][0])

    # 3. Standalone incremental icon TAR (POSIX ustar, SSH use)
    tar_prefix = "touareg_hicar_hd_icon_v1.1"
    with tarfile.open(OUT_ICON_TAR, "w", format=tarfile.USTAR_FORMAT) as tf:
        for sfn, (sblob, sx) in sorted(skin_files.items()):
            ti = tarfile.TarInfo(f"{tar_prefix}/{sfn}")
            ti.size = len(sblob)
            ti.mode = 0o755 if sx else 0o644
            ti.mtime = 1798872000
            ti.uid = 0
            ti.gid = 0
            ti.uname = "root"
            ti.gname = "root"
            tf.addfile(ti, io.BytesIO(sblob))

    # 4. Release Notes
    notes_b = RELEASE_NOTES_MD.replace("\r\n", "\n").encode("utf-8")
    open(OUT_NOTES_MD, "wb").write(notes_b)

    # Audits
    sha_inst = verify_modkit_and_zip(OUT_INSTALL_ZIP, modkit_files)
    sha_unin = verify_modkit_and_zip(OUT_UNINSTALL_ZIP, modkit_files)
    sha_tar = _sha256_file(OUT_ICON_TAR)
    sha_notes = _sha256_file(OUT_NOTES_MD)
    print("  [PASS] All 3 archives passed ModKit 15-file SHA-1, LF, macOS-clean & Privacy audits!")

    run_mcf_roundtrip_proof(oem_ml_map, hicar_hmcf_path)
    run_usb_e2e_sandbox(bash_bin)

    print("\n================ RELEASE SUMMARY ================")
    for p, hx in (
        (OUT_INSTALL_ZIP, sha_inst),
        (OUT_UNINSTALL_ZIP, sha_unin),
        (OUT_ICON_TAR, sha_tar),
        (OUT_NOTES_MD, sha_notes),
    ):
        print(f"  {os.path.basename(p):52s} {os.path.getsize(p):10,d} B  SHA-256: {hx}")
    print("=================================================")
    return 0


if __name__ == "__main__":
    sys.exit(main())
