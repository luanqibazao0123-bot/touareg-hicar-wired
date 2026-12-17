#!/usr/bin/env python3
"""
VW Touareg CR7 (MH2p_CN_VWG36_P2878) skin3 HUAWEI HiCar Icon Renderer.

Renders all 11 MirrorLink-exclusive physical MCF image slots into OEM-style
HUAWEI HiCar RGBA8888 assets (classic Huawei HiCar blue-cyan gradient badge +
crisp white wireless-arc & HiCar emblem + VW Discover Premium typography),
strictly matching P2878 pixel dimensions, alpha geometry, and anti-fringing
encoding so Apple CarPlay, ICCOA CarLink, and HUAWEI HiCar harmonize side by side.

Zero hardcoded user paths; pure Pillow + Python stdlib.
"""

import math
import os
import struct
import zlib

from PIL import Image, ImageDraw, ImageFilter, ImageFont

MCF_MAGIC = b"\x89MCF\r\n\x1a\n"

# ---------------------------------------------------------------------------
# Strict Protocol Isolation Guards (42 Forbidden-to-Touch Physical MCF IDs)
# ---------------------------------------------------------------------------
FORBIDDEN_MCF_IDS = {
    # Regression & logo-free layer2 glow-ring guards
    2348: "IMAGE_3459 climate gesture help tutorial (regression guard)",
    2932: "IMAGE_2972 layer2 MirrorLink large audio plate glow ring (logo-free)",
    2673: "IMAGE_3076 layer2 MirrorLink small audio plate glow ring (logo-free)",
    2941: "IMAGE_2960 layer2 CarLife large audio plate glow ring (logo-free)",
    2681: "IMAGE_3064 layer2 CarLife small audio plate glow ring (logo-free)",
    # Baidu CarLife / ICCOA CarLink (11 exclusive IDs - NEVER touch!)
    2271: "ICCOA/CarLife Home 240x64 (IMAGE_3479)",
    2275: "ICCOA/CarLife App-Connect 240x64 (IMAGE_2348)",
    2399: "ICCOA/CarLife 206x92 narrow (IMAGE_2360)",
    2404: "ICCOA/CarLife 206x92 button active (IMAGE_2354)",
    2405: "ICCOA/CarLife 206x92 button inactive (IMAGE_2353)",
    2656: "ICCOA/CarLife Main Menu 192x198 (IMAGE_3395)",
    1499: "ICCOA/CarLife Sidebar 72x72 (IMAGE_3396)",
    2943: "ICCOA/CarLife Large Audio Plate normal (IMAGE_2959)",
    2942: "ICCOA/CarLife Large Audio Plate active (IMAGE_2960 L1)",
    2683: "ICCOA/CarLife Small Audio Plate normal (IMAGE_3063)",
    2682: "ICCOA/CarLife Small Audio Plate active (IMAGE_3064 L1)",
    # Apple CarPlay (14 exclusive IDs - NEVER touch!)
    2270: "Apple CarPlay Home 240x64 (IMAGE_3480)",
    2274: "Apple CarPlay App-Connect 240x64 (IMAGE_2349)",
    2398: "Apple CarPlay 206x92 narrow/inactive (IMAGE_2355/2361)",
    2403: "Apple CarPlay 206x92 button active (IMAGE_2356)",
    2654: "Apple CarPlay Main Menu 192x198 (IMAGE_3400)",
    1496: "Apple CarPlay Sidebar 72x72 (IMAGE_3401)",
    2940: "Apple CarPlay Large Audio Plate normal (IMAGE_2963)",
    2939: "Apple CarPlay Large Audio Plate active (IMAGE_2964 L1)",
    2938: "Apple CarPlay Large Audio Plate glow ring (IMAGE_2964 L2)",
    2680: "Apple CarPlay Small Audio Plate normal (IMAGE_3067)",
    2679: "Apple CarPlay Small Audio Plate active (IMAGE_3068 L1)",
    2678: "Apple CarPlay Small Audio Plate glow ring (IMAGE_3068 L2)",
    1221: "Apple CarPlay Phone Controlbar inactive (IMAGE_2753)",
    1220: "Apple CarPlay Phone Controlbar active (IMAGE_2754)",
    # Android Auto (12 exclusive IDs - NEVER touch!)
    2272: "Android Auto Home 240x64 (IMAGE_3478)",
    2276: "Android Auto App-Connect 240x64 (IMAGE_2347)",
    2400: "Android Auto 206x92 narrow/inactive (IMAGE_2351/2359)",
    2406: "Android Auto 206x92 button active (IMAGE_2352)",
    2658: "Android Auto Main Menu 192x198 (IMAGE_3391)",
    1501: "Android Auto Sidebar 72x72 (IMAGE_3392)",
    2946: "Android Auto Large Audio Plate normal (IMAGE_2955)",
    2945: "Android Auto Large Audio Plate active (IMAGE_2956 L1)",
    2944: "Android Auto Large Audio Plate glow ring (IMAGE_2956 L2)",
    2688: "Android Auto Small Audio Plate normal (IMAGE_3057)",
    2687: "Android Auto Small Audio Plate active (IMAGE_3058 L1)",
    2686: "Android Auto Small Audio Plate glow ring (IMAGE_3058 L2)",
}

# Exact 11 MirrorLink-exclusive logo physical MCF IDs verified from P2878 skin3/images.res
# Format: mcf_id -> (expected_w, expected_h, expected_fmt, logical_image_id, role_slug, description)
HICAR_MCF_SPECS = {
    2269: (240, 64,  0x1104, 3481, "home_card_240x64",      "Home App-Connect tile (Smlbt, active A=255)"),
    2273: (240, 64,  0x1104, 2350, "appconn_240x64",        "App-Connect fullscreen 3-icon page (Sm_B005 idle)"),
    2397: (206, 92,  0x1104, 2362, "narrow_4proto_206x92",  "App-Connect 4-protocol narrow mode (Sm_B005)"),
    2401: (206, 92,  0x1104, 2358, "btn_active_206x92",     "Device list HiCar button active (Sm_B005, A=255)"),
    2402: (206, 92,  0x1104, 2357, "btn_inactive_206x92",   "Device list HiCar button inactive (Sm_B005)"),
    2652: (192, 198, 0x1104, 3406, "mainmenu_192x198",      "Main Menu VW 3D metallic tile + HiCar emblem"),
    1492: (72,  72,  0x1104, 3407, "sidebar_72x72",         "Sidebar / quick-bar active small icon"),
    2934: (302, 302, 0x1104, 2971, "audiolg_norm_302x302",  "Large audio source plate normal (corner badge only)"),
    2933: (302, 302, 0x1104, 2972, "audiolg_act_302x302",   "Large audio source plate active (corner badge only)"),
    2675: (182, 214, 0x1104, 3075, "audiosm_norm_182x214",  "Small audio source plate normal (corner badge only)"),
    2674: (182, 214, 0x1104, 3076, "audiosm_act_182x214",   "Small audio source plate active (corner badge only)"),
}

assert not (set(HICAR_MCF_SPECS) & set(FORBIDDEN_MCF_IDS)), "Target HiCar MCF IDs overlap forbidden guard IDs!"
assert len(HICAR_MCF_SPECS) == 11
assert len(FORBIDDEN_MCF_IDS) == 42

# Read-only OEM sibling audio plates for clean dark speaker-cone recovery under top-right corner badge
LARGE_NORM_SIBLINGS = [2900, 2903, 2906, 2909, 2912, 2915, 2918, 2921, 2924, 2927, 2930, 2937, 2946]
LARGE_ACT_SIBLINGS  = [2902, 2905, 2908, 2911, 2914, 2917, 2920, 2923, 2926, 2929, 2936, 2945]
SMALL_NORM_CLEAN_BG = 2677
SMALL_ACT_CLEAN_BG  = 2667


def _load_sans_font(size_px, weight="regular"):
    """Load clean geometric sans-serif matching VW Discover Premium / Huawei HarmonyOS Sans."""
    if weight == "bold":
        candidates = [
            r"C:\Windows\Fonts\segoeuib.ttf",
            r"C:\Windows\Fonts\seguisb.ttf",
            r"C:\Windows\Fonts\arialbd.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        ]
    elif weight == "semibold":
        candidates = [
            r"C:\Windows\Fonts\seguisb.ttf",
            r"C:\Windows\Fonts\segoeuib.ttf",
            r"C:\Windows\Fonts\arialbd.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        ]
    else:
        candidates = [
            r"C:\Windows\Fonts\segoeui.ttf",
            r"C:\Windows\Fonts\segoeuisl.ttf",
            r"C:\Windows\Fonts\arial.ttf",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        ]
    for p in candidates:
        if os.path.exists(p):
            try:
                return ImageFont.truetype(p, max(6, int(round(size_px))))
            except Exception:
                pass
    return ImageFont.load_default()


def _draw_round_arc(draw, cx, cy, radius, start_deg, end_deg, width, fill):
    """Draw a smooth circular arc with rounded endcaps (angles in degrees, 0=right, -90=up)."""
    # Sample smooth polyline with round caps for razor-sharp supersampled rendering
    steps = max(24, int(abs(end_deg - start_deg) * 1.5))
    pts = []
    for i in range(steps + 1):
        ang = math.radians(start_deg + (end_deg - start_deg) * (i / float(steps)))
        pts.append((cx + radius * math.cos(ang), cy + radius * math.sin(ang)))
    draw.line(pts, fill=fill, width=width, joint="curve")
    r_cap = width / 2.0
    for px, py in (pts[0], pts[-1]):
        draw.ellipse([px - r_cap, py - r_cap, px + r_cap, py + r_cap], fill=fill)


def _bleed_transparent_rgb(img, passes=3, default_zero_rgb=(255, 255, 255)):
    """
    Bleed RGB values from opaque/semi-opaque pixels into neighboring alpha=0 pixels
    so OpenGL ES bilinear texture filtering on P2878 produces ZERO dark or light edge halos.
    """
    w, h = img.size
    out = img.copy()
    px = out.load()

    # Initialize alpha=0 pixels to sentinel (-1) tracking mask
    valid = [[px[x, y][3] > 0 for x in range(w)] for y in range(h)]
    rgb = [[px[x, y][:3] for x in range(w)] for y in range(h)]

    for _ in range(passes):
        next_valid = [row[:] for row in valid]
        next_rgb = [row[:] for row in rgb]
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
                    next_rgb[y][x] = (rs // cnt, gs // cnt, bs // cnt)
                    next_valid[y][x] = True
        valid, rgb = next_valid, next_rgb

    for y in range(h):
        for x in range(w):
            a = px[x, y][3]
            if a == 0:
                c = rgb[y][x] if valid[y][x] else default_zero_rgb
                px[x, y] = (c[0], c[1], c[2], 0)
    return out


def render_hicar_badge(size_px, corner_ratio=0.225, supersample=8, bevel_3d=False):
    """
    Render the classic HUAWEI HiCar blue-cyan diagonal gradient rounded-square badge
    with crisp pure-white concentric wireless signal arcs + bold 'HiCar' (or 'Hi' on <=34px)
    logo mark, at high supersampling for crisp OEM-grade legibility.
    """
    S = supersample
    N = size_px * S

    # 1. Rounded-square alpha mask
    mask_hi = Image.new("L", (N, N), 0)
    rad = int(round(N * corner_ratio))
    ImageDraw.Draw(mask_hi).rounded_rectangle([0, 0, N - 1, N - 1], radius=rad, fill=255)

    # 2. Classic Huawei HiCar blue-cyan diagonal gradient (rendered at 2x for fast smooth ramp)
    G = size_px * 2
    grad = Image.new("RGBA", (G, G), (0, 0, 0, 0))
    gpx = grad.load()
    inv_g = 1.0 / max(1, G - 1)
    for y in range(G):
        ny = y * inv_g  # 0 top -> 1 bottom
        for x in range(G):
            nx = x * inv_g  # 0 left -> 1 right
            # Diagonal from bottom-left (0.0) to top-right (1.0)
            t = 0.52 * nx + 0.48 * (1.0 - ny)
            t = max(0.0, min(1.0, t))
            # Multi-stop Huawei HiCar palette:
            # t=0.00: #0C52FF (12, 82, 255)   deep Huawei royal blue
            # t=0.52: #0092FF (0, 146, 255)   vivid Huawei azure
            # t=1.00: #00D8FF (0, 216, 255)   luminous HiCar cyan
            if t < 0.52:
                u = t / 0.52
                r = 12.0 * (1.0 - u) + 0.0 * u
                g = 82.0 * (1.0 - u) + 146.0 * u
                b = 255.0
            else:
                u = (t - 0.52) / 0.48
                r = 0.0
                g = 146.0 * (1.0 - u) + 218.0 * u
                b = 255.0

            # Subtle automotive upper-left specular sheen (glass polish)
            dx_s = (nx - 0.28) * 1.15
            dy_s = (ny - 0.16) * 1.35
            d2 = dx_s * dx_s + dy_s * dy_s
            sheen = max(0.0, 1.0 - d2 * 1.8)
            sheen = sheen * sheen * (26.0 if bevel_3d else 18.0)

            # Subtle bottom edge richness for 3D depth
            shade = max(0.0, (ny - 0.72) / 0.28) * (18.0 if bevel_3d else 10.0)

            rr = max(0, min(255, int(round(r + sheen * 0.65 - shade * 0.4))))
            gg = max(0, min(255, int(round(g + sheen * 0.85 - shade * 0.7))))
            bb = max(0, min(255, int(round(b + sheen * 0.35 - shade * 0.5))))
            gpx[x, y] = (rr, gg, bb, 255)

    bg_hi = grad.resize((N, N), Image.Resampling.BILINEAR)

    # 3. Subtle crisp 1px bright inner rim highlight (prevents edge muddiness on obsidian VW UI)
    rim = Image.new("RGBA", (N, N), (0, 0, 0, 0))
    rim_w = max(S, int(round(N * 0.024)))
    ImageDraw.Draw(rim).rounded_rectangle(
        [rim_w // 2, rim_w // 2, N - 1 - rim_w // 2, N - 1 - rim_w // 2],
        radius=max(2, rad - rim_w // 2),
        outline=(255, 255, 255, 58 if bevel_3d else 46),
        width=rim_w,
    )
    bg_hi = Image.alpha_composite(bg_hi, rim)

    # 4. Pure-white HiCar emblem layer (wireless arcs + crisp 'HiCar' / 'Hi' wordmark)
    glyph_mask = Image.new("L", (N, N), 0)
    dg = ImageDraw.Draw(glyph_mask)
    cx = N / 2.0

    if size_px >= 40:
        # Upper concentric Huawei HiCar wireless-connect wave arcs (centered cleanly above wordmark)
        arc_cy = N * 0.475
        stroke_outer = max(2, int(round(N * 0.056)))
        stroke_inner = max(2, int(round(N * 0.052)))
        _draw_round_arc(dg, cx, arc_cy, N * 0.305, -134.0, -46.0, stroke_outer, 255)
        _draw_round_arc(dg, cx, arc_cy, N * 0.195, -130.0, -50.0, stroke_inner, 255)

        # Crisp bold white 'HiCar' wordmark centered cleanly in lower-mid zone
        text = "HiCar"
        # Auto-fit font size so 'HiCar' spans ~78% of badge width cleanly
        target_w = N * 0.78
        f_sz = N * 0.32
        font = _load_sans_font(f_sz, weight="bold")
        tb = dg.textbbox((0, 0), text, font=font)
        tw = tb[2] - tb[0]
        if tw > 0:
            f_sz = f_sz * (target_w / float(tw))
            font = _load_sans_font(f_sz, weight="bold")
            tb = dg.textbbox((0, 0), text, font=font)
            tw = tb[2] - tb[0]
        th = tb[3] - tb[1]
        tx = cx - tw / 2.0 - tb[0]
        ty = N * 0.665 - th / 2.0 - tb[1]
        dg.text((tx, ty), text, font=font, fill=255)
    else:
        # Compact <=34px badge (Sidebar 32x32, Small Audio Plate 32x32):
        # Bold dual wireless arcs + ultra-crisp bold 'Hi' monogram (100% readable at arm's length!)
        arc_cy = N * 0.47
        stroke_outer = max(2, int(round(N * 0.068)))
        stroke_inner = max(2, int(round(N * 0.062)))
        _draw_round_arc(dg, cx, arc_cy, N * 0.315, -135.0, -45.0, stroke_outer, 255)
        _draw_round_arc(dg, cx, arc_cy, N * 0.195, -130.0, -50.0, stroke_inner, 255)

        text = "Hi"
        target_w = N * 0.55
        f_sz = N * 0.44
        font = _load_sans_font(f_sz, weight="bold")
        tb = dg.textbbox((0, 0), text, font=font)
        tw = tb[2] - tb[0]
        if tw > 0:
            f_sz = f_sz * (target_w / float(tw))
            font = _load_sans_font(f_sz, weight="bold")
            tb = dg.textbbox((0, 0), text, font=font)
            tw = tb[2] - tb[0]
        th = tb[3] - tb[1]
        tx = cx - tw / 2.0 - tb[0]
        ty = N * 0.67 - th / 2.0 - tb[1]
        dg.text((tx, ty), text, font=font, fill=255)

    # Subtle deep-blue drop shadow behind white glyph for crisp contrast against cyan top-right
    sh_layer = Image.new("RGBA", (N, N), (0, 38, 128, 0))
    sh_alpha = glyph_mask.point(lambda v: int(round(v * 92 / 255.0)))
    sh_solid = Image.new("RGBA", (N, N), (0, 38, 128, 255))
    sh_solid.putalpha(sh_alpha)
    sh_layer.alpha_composite(sh_solid, (0, max(1, int(round(N * 0.022)))))
    sh_layer = sh_layer.filter(ImageFilter.GaussianBlur(radius=max(1.0, N * 0.016)))
    bg_hi = Image.alpha_composite(bg_hi, sh_layer)

    # Composite pure-white glyph
    white_glyph = Image.new("RGBA", (N, N), (255, 255, 255, 255))
    white_glyph.putalpha(glyph_mask)
    bg_hi = Image.alpha_composite(bg_hi, white_glyph)

    # Clip cleanly to rounded-square alpha mask and downsample with LANCZOS
    bg_hi.putalpha(mask_hi)
    badge = bg_hi.resize((size_px, size_px), Image.Resampling.LANCZOS)

    # Optional crisp 1px top highlight / bottom chamfer for 3D Main Menu tile
    if bevel_3d:
        bpx = badge.load()
        for y in range(size_px):
            for x in range(size_px):
                r, g, b, a = bpx[x, y]
                if a > 160:
                    above_a = bpx[x, y - 1][3] if y > 0 else 0
                    below_a = bpx[x, y + 1][3] if y < size_px - 1 else 0
                    if above_a < 128:
                        bpx[x, y] = (min(255, r + 42), min(255, g + 36), min(255, b + 20), a)
                    elif below_a < 128:
                        bpx[x, y] = (max(0, r - 28), max(0, g - 28), max(0, b - 20), a)

    return badge


def _scale_alpha(img, max_alpha):
    """Uniformly scale an RGBA image's alpha channel to max_alpha (0..255)."""
    if max_alpha >= 255:
        return img
    r, g, b, a = img.split()
    a = a.point(lambda v: int(round(v * max_alpha / 255.0)))
    return Image.merge("RGBA", (r, g, b, a))


def render_horizontal_240x64(badge_alpha=255, text_alpha=255):
    """
    240x64 horizontal lockup for MCF[2269] (Home card active) & MCF[2273] (App-Connect idle).
    Pixel-aligned to OEM Apple CarPlay MCF[2270]/[2274] & ICCOA CarLink MCF[2271]/[2275]:
      - 48x48 classic Huawei HiCar blue-cyan rounded-square badge at y=8..56
      - Crisp VW-style white 'HUAWEI HiCar' wordmark horizontally centered
      - Anti-fringing RGB color bleed across transparent boundaries
    """
    W, H = 240, 64
    S = 4

    badge_sz = 48
    gap_px = 12
    text = "HUAWEI HiCar"

    # Render supersampled white text mask (23.5px exact match to ICCOA CarLink & Apple CarPlay)
    txt_mask_hi = Image.new("L", (W * S, H * S), 0)
    d = ImageDraw.Draw(txt_mask_hi)
    font = _load_sans_font(23.5 * S, weight="regular")
    tb = d.textbbox((0, 0), text, font=font)
    tw_px = (tb[2] - tb[0]) / float(S)

    total_w = badge_sz + gap_px + tw_px
    start_x = int(round((W - total_w) / 2.0))
    badge_y = 8  # exact OEM y=8..56

    tx_hi = (start_x + badge_sz + gap_px) * S - tb[0]
    ty_hi = int(round(32.5 * S - (tb[1] + tb[3]) / 2.0))
    d.text((tx_hi, ty_hi), text, font=font, fill=255)
    txt_mask = txt_mask_hi.resize((W, H), Image.Resampling.LANCZOS)
    if text_alpha < 255:
        txt_mask = txt_mask.point(lambda v: int(round(v * text_alpha / 255.0)))

    canvas = Image.new("RGBA", (W, H), (255, 255, 255, 0))
    white_txt = Image.new("RGBA", (W, H), (255, 255, 255, 255))
    white_txt.putalpha(txt_mask)
    canvas.alpha_composite(white_txt, (0, 0))

    badge = render_hicar_badge(badge_sz, corner_ratio=0.225, supersample=8, bevel_3d=False)
    badge = _scale_alpha(badge, badge_alpha)
    canvas.alpha_composite(badge, (start_x, badge_y))

    return _bleed_transparent_rgb(canvas, passes=3, default_zero_rgb=(255, 255, 255))


def render_compact_206x92(badge_alpha=255, text_alpha=255):
    """
    206x92 narrow/button lockup for MCF[2397] (narrow), MCF[2401] (active), MCF[2402] (inactive).
    Pixel-aligned to OEM MCF[2398]/[2403]/[2404]/[2405] vertical center y=25..67:
      - 42x42 Huawei HiCar blue-cyan rounded-square badge
      - Crisp VW-style white 'HUAWEI HiCar' wordmark horizontally centered with balanced margins
    """
    W, H = 206, 92
    S = 4

    badge_sz = 42
    gap_px = 9
    text = "HUAWEI HiCar"

    txt_mask_hi = Image.new("L", (W * S, H * S), 0)
    d = ImageDraw.Draw(txt_mask_hi)
    font = _load_sans_font(20.0 * S, weight="regular")
    tb = d.textbbox((0, 0), text, font=font)
    tw_px = (tb[2] - tb[0]) / float(S)

    total_w = badge_sz + gap_px + tw_px
    start_x = int(round((W - total_w) / 2.0))
    badge_y = int(round((H - badge_sz) / 2.0))  # y=25..67

    tx_hi = (start_x + badge_sz + gap_px) * S - tb[0]
    ty_hi = int(round(46.5 * S - (tb[1] + tb[3]) / 2.0))
    d.text((tx_hi, ty_hi), text, font=font, fill=255)
    txt_mask = txt_mask_hi.resize((W, H), Image.Resampling.LANCZOS)
    if text_alpha < 255:
        txt_mask = txt_mask.point(lambda v: int(round(v * text_alpha / 255.0)))

    canvas = Image.new("RGBA", (W, H), (255, 255, 255, 0))
    white_txt = Image.new("RGBA", (W, H), (255, 255, 255, 255))
    white_txt.putalpha(txt_mask)
    canvas.alpha_composite(white_txt, (0, 0))

    badge = render_hicar_badge(badge_sz, corner_ratio=0.225, supersample=8, bevel_3d=False)
    badge = _scale_alpha(badge, badge_alpha)
    canvas.alpha_composite(badge, (start_x, badge_y))

    return _bleed_transparent_rgb(canvas, passes=3, default_zero_rgb=(255, 255, 255))


def _solve_3x3(A, b):
    """Pure-Python 3x3 Gaussian elimination for 2D metallic plane fitting."""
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
    """
    Preserve 100% of the authentic OEM VW Discover Premium 3D brushed-metal outer bezel,
    drop shadow, and bottom blue-white ambient glow dot (pixel-identical across OEM
    2652/2656/2657/2658 outside the central emblem zone), while fitting a smooth
    metallic tile face across (61..133, 36..108).
    """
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
    s_x  = sum(x for x, y, *_ in samples)
    s_y  = sum(y for x, y, *_ in samples)
    n    = float(len(samples))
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


def render_mainmenu_192x198(oem_images):
    """
    192x198 Main Menu active CIO icon for MCF[2652].
    Preserves 100% of OEM VW Discover Premium 3D dark brushed-metal rounded tile, outer
    bezel, drop shadow, and bottom blue-white ambient glow dot, compositing a 3D bevelled
    62x62 Huawei HiCar blue-cyan rounded-square emblem dead-center inside the tile face.
    """
    tile = _fit_clean_vw_metal_face(oem_images[2656], oem_images[2657], oem_images[2658])

    bw, bh = 60, 60
    bx, by = 66, 42  # exact OEM tile face center (96, 72) matching CarLife/ICCOA 2656
    badge = render_hicar_badge(bw, corner_ratio=0.225, supersample=8, bevel_3d=True)

    # Realistic soft drop shadow matching OEM metallic relief
    sh_layer = Image.new("RGBA", tile.size, (0, 0, 0, 0))
    sh_blk = Image.new("RGBA", (bw, bh), (0, 0, 0, 255))
    sh_blk.putalpha(badge.split()[3].point(lambda v: int(round(v * 165 / 255.0))))
    sh_layer.alpha_composite(sh_blk, (bx, by + 3))
    sh_layer = sh_layer.filter(ImageFilter.GaussianBlur(radius=2.2))
    tile = Image.alpha_composite(tile, sh_layer)

    # Subtle ambient cyan under-reflection on metal face right beneath the badge
    glow = Image.new("RGBA", tile.size, (0, 0, 0, 0))
    ImageDraw.Draw(glow).ellipse([bx + 6, by + bh - 8, bx + bw - 6, by + bh + 6], fill=(0, 175, 255, 36))
    glow = glow.filter(ImageFilter.GaussianBlur(radius=4.0))
    tile = Image.alpha_composite(tile, glow)

    tile.alpha_composite(badge, (bx, by))
    return tile


def render_sidebar_72x72():
    """
    72x72 Sidebar / Quick-bar active icon for MCF[1492].
    Aligned to OEM MirrorLink MCF[1492] bbox=(20, 22, 53, 54) & CarPlay MCF[1496]:
      - 32x32 Huawei HiCar blue-cyan rounded-square badge centered at (20, 21)
        with delicate 1px bottom drop shadow and anti-fringing RGB bleed.
    """
    W, H = 72, 72
    bw, bh = 32, 32
    bx, by = 20, 21

    badge = render_hicar_badge(bw, corner_ratio=0.22, supersample=8, bevel_3d=False)

    canvas = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    sh = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    sh_blk = Image.new("RGBA", (bw, bh), (0, 0, 0, 255))
    sh_blk.putalpha(badge.split()[3].point(lambda v: int(round(v * 95 / 255.0))))
    sh.alpha_composite(sh_blk, (bx, by + 1))
    sh = sh.filter(ImageFilter.GaussianBlur(radius=0.8))
    canvas = Image.alpha_composite(canvas, sh)

    canvas.alpha_composite(badge, (bx, by))
    return _bleed_transparent_rgb(canvas, passes=2, default_zero_rgb=(0, 0, 0))


def _recover_clean_large_corner(oem_images, base_id, sibling_ids, box):
    """Recover clean dark 3D speaker-cone background underneath the top-right badge box."""
    x0, y0, x1, y1 = box
    base = oem_images[base_id].copy()
    sib_pxs = [oem_images[sid].load() for sid in sibling_ids if sid in oem_images]
    bw, bh = x1 - x0, y1 - y0
    patch = Image.new("RGBA", (bw, bh), (0, 0, 0, 255))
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

    patch = patch.filter(ImageFilter.GaussianBlur(radius=1.1))
    return patch


def render_audio_plate_patch(oem_images, target_id):
    """
    Losslessly replace ONLY the top-right MirrorLink corner badge on OEM audio source
    plates (2934, 2933, 2675, 2674). Every single pixel of the 3D speaker cone, bezel,
    shadow, and bottom active glow outside the corner badge zone stays 100% OEM!
    """
    base = oem_images[target_id].copy()

    if target_id in (2934, 2933):
        # Clean wider shadow box covering OEM MirrorLink diff (194..266, 34..107)
        cx0, cy0, cx1, cy1 = 194, 34, 267, 108
        sibs = LARGE_NORM_SIBLINGS if target_id == 2934 else LARGE_ACT_SIBLINGS
        clean_patch = _recover_clean_large_corner(oem_images, target_id, sibs, (cx0, cy0, cx1, cy1))
        # Feather 3px around recovery box into OEM speaker cone for seamless zero-seam blend
        bpx = base.load()
        cpx = clean_patch.load()
        cw, ch = cx1 - cx0, cy1 - cy0
        for y in range(ch):
            for x in range(cw):
                edge = min(x, cw - 1 - x, y, ch - 1 - y)
                orig = bpx[cx0 + x, cy0 + y]
                fg = cpx[x, y]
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
        # Composite 59x59 Huawei HiCar badge at exact OEM corner position (202, 39)
        bx0, by0, bw = 202, 39, 59
        badge = render_hicar_badge(bw, corner_ratio=11.0 / bw, supersample=8, bevel_3d=False)
        base.alpha_composite(badge, (bx0, by0))
        return base

    if target_id in (2675, 2674):
        # Copy exact OEM clean speaker cone across verified MirrorLink diff box (114..150, 36..72)
        clean_full = oem_images[SMALL_NORM_CLEAN_BG if target_id == 2675 else SMALL_ACT_CLEAN_BG]
        bpx = base.load()
        cfpx = clean_full.load()
        for y in range(36, 73):
            for x in range(114, 151):
                bpx[x, y] = cfpx[x, y]
        bx0, by0, bw = 116, 38, 32
        badge = render_hicar_badge(bw, corner_ratio=6.0 / bw, supersample=8, bevel_3d=False)
        base.alpha_composite(badge, (bx0, by0))
        return base

    raise ValueError(f"Unsupported MirrorLink audio plate target_id={target_id}")


def parse_mcf_toc(data):
    assert data[:8] == MCF_MAGIC, f"Invalid MCF magic: {data[:8]!r}"
    num_entries = struct.unpack_from("<I", data, 0x30)[0]
    toc_end = 0x34 + num_entries * 16
    entries = [struct.unpack_from("<4sIII", data, 0x34 + i * 16) for i in range(num_entries)]
    return num_entries, toc_end, entries


def decode_mcf_ids(mcf_data, wanted_ids):
    """Decode specific MCF IDs into PIL RGBA Images from raw MCF bytes."""
    _, _, entries = parse_mcf_toc(mcf_data)
    wanted = set(wanted_ids)
    out = {}
    for _, eid, off, sz in entries:
        if eid in wanted:
            blk = mcf_data[off : off + sz]
            w, h, fmt, _flg = struct.unpack_from("<HHHH", blk, 0x1C)
            assert fmt == 0x1104, f"MCF id={eid}: expected RGBA8888 0x1104, got 0x{fmt:04x}"
            raw = zlib.decompress(blk[0x24 : sz - 4])
            assert len(raw) == w * h * 4
            out[eid] = Image.frombytes("RGBA", (w, h), raw)
    return out


def generate_all_11_hicar_icons(oem_mcf_bytes, save_png_dir=None):
    """Synthesize all 11 HUAWEI HiCar RGBA8888 PIL Images aligned to P2878 OEM skin3 MirrorLink slots."""
    need_oem = {
        2656, 2657, 2658,
        2934, 2933, 2675, 2674,
        SMALL_NORM_CLEAN_BG, SMALL_ACT_CLEAN_BG,
    }
    need_oem.update(LARGE_NORM_SIBLINGS)
    need_oem.update(LARGE_ACT_SIBLINGS)
    oem_imgs = decode_mcf_ids(oem_mcf_bytes, need_oem)

    icons = {
        2269: render_horizontal_240x64(badge_alpha=255, text_alpha=255),
        2273: render_horizontal_240x64(badge_alpha=210, text_alpha=138),
        2397: render_compact_206x92(badge_alpha=205, text_alpha=132),
        2401: render_compact_206x92(badge_alpha=255, text_alpha=255),
        2402: render_compact_206x92(badge_alpha=195, text_alpha=125),
        2652: render_mainmenu_192x198(oem_imgs),
        1492: render_sidebar_72x72(),
        2934: render_audio_plate_patch(oem_imgs, 2934),
        2933: render_audio_plate_patch(oem_imgs, 2933),
        2675: render_audio_plate_patch(oem_imgs, 2675),
        2674: render_audio_plate_patch(oem_imgs, 2674),
    }

    assert set(icons.keys()) == set(HICAR_MCF_SPECS.keys())
    for eid, img in sorted(icons.items()):
        exp_w, exp_h, _, _, slug, _ = HICAR_MCF_SPECS[eid]
        assert img.mode == "RGBA" and img.size == (exp_w, exp_h), (
            f"Generated HiCar icon id={eid} size={img.size} mode={img.mode} != expected ({exp_w},{exp_h}) RGBA"
        )
        if save_png_dir:
            os.makedirs(save_png_dir, exist_ok=True)
            img.save(os.path.join(save_png_dir, f"mcf_{eid}_{slug}.png"), format="PNG")
    return icons


def render_preview_sheet(oem_mcf_bytes, hicar_icons, out_png_path, iccoa_mcf_bytes=None):
    """
    Generate high-clarity visual review sheet (`preview_hicar_icons.png`):
      - Top banner: Simulated VW Discover Premium App-Connect 3-Icon Coexistence Mockup
        (Apple CarPlay + ICCOA CarLink + NEW HUAWEI HiCar side by side on dark obsidian UI,
         for BOTH Home Screen Big Tile active state AND App-Connect Fullscreen idle state!)
      - Full 11-row grid: OEM MirrorLink vs NEW HUAWEI HiCar vs Untouched Coexisting CarPlay / ICCOA
    """
    ref_mcf = iccoa_mcf_bytes if iccoa_mcf_bytes is not None else oem_mcf_bytes
    need_oem = set(HICAR_MCF_SPECS.keys()) | {2270, 2274, 2403, 2654, 1496, 2940, 2939, 2680, 2679}
    need_ref = {2270, 2271, 2274, 2275, 2398, 2399, 2403, 2404, 2405, 2654, 2656, 1496, 1499, 2940, 2943, 2942, 2683, 2682}
    oem_imgs = decode_mcf_ids(oem_mcf_bytes, need_oem)
    ref_imgs = decode_mcf_ids(ref_mcf, need_ref)

    font_hdr = _load_sans_font(20, weight="bold")
    font_sub = _load_sans_font(13, weight="regular")
    font_lbl = _load_sans_font(14, weight="semibold")
    font_sm  = _load_sans_font(12, weight="regular")

    rows = [
        (2269, "Home Tile 240x64 (A=255)",      2271, "ICCOA CarLink [2271] INTACT"),
        (2273, "App-Connect 240x64 (Idle)",     2275, "ICCOA CarLink [2275] INTACT"),
        (2397, "Narrow 4-Proto 206x92",         2399, "ICCOA CarLink [2399] INTACT"),
        (2401, "Device Btn Active 206x92",      2404, "ICCOA CarLink [2404] INTACT"),
        (2402, "Device Btn Inactive 206x92",    2405, "ICCOA CarLink [2405] INTACT"),
        (1492, "Sidebar Quick Icon 72x72",      1499, "ICCOA CarLink [1499] INTACT"),
        (2652, "Main Menu 3D Tile 192x198",     2656, "ICCOA CarLink [2656] INTACT"),
        (2934, "Audio Large Normal 302x302",    2943, "ICCOA CarLink [2943] INTACT"),
        (2933, "Audio Large Active 302x302",    2942, "ICCOA CarLink [2942] INTACT"),
        (2675, "Audio Small Normal 182x214",    2683, "ICCOA CarLink [2683] INTACT"),
        (2674, "Audio Small Active 182x214",    2682, "ICCOA CarLink [2682] INTACT"),
    ]

    col_w = 300
    lbl_w = 240
    W = lbl_w + col_w * 3 + 40
    top_h = 74
    mockup_h = 250
    row_hs = [98, 98, 114, 114, 114, 98, 186, 196, 196, 172, 172]
    H = top_h + mockup_h + sum(row_hs) + 34

    canvas = Image.new("RGBA", (W, H), (14, 18, 26, 255))
    d = ImageDraw.Draw(canvas)

    # Header bar
    d.rectangle([0, 0, W, top_h - 6], fill=(20, 28, 42, 255))
    d.text((22, 14), "VW Touareg CR7 (P2878) skin3: HUAWEI HiCar on MirrorLink Slot (3-Icon Coexistence)", font=font_hdr, fill=(240, 248, 255, 255))
    d.text((22, 44), "Incremental In-Place Patch: 11 MirrorLink Logo IDs -> HUAWEI HiCar | Apple CarPlay (14) + ICCOA CarLink (11) 100% Untouched", font=font_sub, fill=(95, 215, 255, 255))

    # Simulated VW Discover Premium App-Connect 3-Icon Coexistence Showcase
    my = top_h + 6
    d.rounded_rectangle([14, my, W - 14, my + mockup_h - 16], radius=12, fill=(9, 12, 18, 255), outline=(45, 72, 108, 255), width=2)
    d.text((32, my + 12), "Simulated P2878 App-Connect 3-Icon Row (CarPlay + ICCOA CarLink + NEW HUAWEI HiCar)", font=font_lbl, fill=(130, 220, 255, 255))

    # Row A: Home Screen Big Tile (Smlbt - active 240x64)
    d.text((32, my + 42), "Home Tile (Smlbt, active A=255):", font=font_sm, fill=(175, 190, 210, 255))
    d.rounded_rectangle([240, my + 34, W - 36, my + 112], radius=8, fill=(16, 21, 30, 255), outline=(40, 50, 68, 255))
    tri_active = [ref_imgs[2270], ref_imgs[2271], hicar_icons[2269]]
    span_w = (W - 36) - 240
    slot_w = span_w // 3
    for idx, im in enumerate(tri_active):
        px = 240 + idx * slot_w + (slot_w - im.size[0]) // 2
        py = my + 34 + (78 - im.size[1]) // 2
        canvas.alpha_composite(im, (px, py))

    # Row B: App-Connect Fullscreen Idle (Sm_B005 - 3-icon wide layout)
    d.text((32, my + 138), "App-Connect Page (Sm_B005 idle):", font=font_sm, fill=(175, 190, 210, 255))
    d.rounded_rectangle([240, my + 126, W - 36, my + 216], radius=8, fill=(12, 16, 23, 255), outline=(40, 50, 68, 255))
    tri_idle = [ref_imgs[2274], ref_imgs[2275], hicar_icons[2273]]
    for idx, im in enumerate(tri_idle):
        px = 240 + idx * slot_w + (slot_w - im.size[0]) // 2
        py = my + 126 + (70 - im.size[1]) // 2
        canvas.alpha_composite(im, (px, py))
    d.text((240 + span_w // 2 - 145, my + 195), "Please connect your mobile device via USB.", font=font_sm, fill=(135, 148, 168, 255))

    # Detailed 11-slot comparison rows
    y = top_h + mockup_h + 4
    for idx, (mid, desc, ctrl_id, ctrl_lbl) in enumerate(rows):
        rh = row_hs[idx]
        bg = (20, 25, 34, 255) if (idx % 2 == 0) else (24, 30, 40, 255)
        d.rectangle([14, y, W - 14, y + rh - 6], fill=bg, outline=(42, 52, 70, 255))

        d.text((26, y + rh // 2 - 20), f"#{idx + 1:02d}  MCF[{mid}]", font=font_lbl, fill=(100, 215, 255, 255))
        d.text((26, y + rh // 2 + 2), desc, font=font_sm, fill=(185, 198, 218, 255))

        cells = [
            (oem_imgs[mid],      f"OEM MirrorLink [{mid}]", (180, 190, 205, 255)),
            (hicar_icons[mid],   f"NEW HUAWEI HiCar [{mid}]", (90, 230, 255, 255)),
            (ref_imgs[ctrl_id],  ctrl_lbl, (130, 235, 165, 255)),
        ]
        for c_i, (im, c_lbl, c_col) in enumerate(cells):
            cx0 = lbl_w + c_i * col_w + 16
            cy0 = y + 6
            cw = col_w - 20
            ch = rh - 32
            d.rectangle([cx0, cy0, cx0 + cw, cy0 + ch], fill=(11, 14, 20, 255), outline=(48, 58, 76, 255))
            iw, ih = im.size
            scale = min((cw - 14) / float(iw), (ch - 10) / float(ih), 1.0)
            nw, nh = max(1, int(round(iw * scale))), max(1, int(round(ih * scale)))
            rim = im.resize((nw, nh), Image.Resampling.LANCZOS) if scale < 1.0 else im
            canvas.alpha_composite(rim, (cx0 + (cw - nw) // 2, cy0 + (ch - nh) // 2))
            d.text((cx0 + 4, cy0 + ch + 3), c_lbl, font=font_sm, fill=c_col)
        y += rh

    os.makedirs(os.path.dirname(os.path.abspath(out_png_path)), exist_ok=True)
    canvas.save(out_png_path, format="PNG")
    return out_png_path
