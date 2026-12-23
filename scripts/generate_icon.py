#!/usr/bin/env python3
"""
Generate a studio-grade 512x512 RGBA Raycast Store icon for DevCrypto Privacy & AI Bar.
Renders at 2048x2048 (4x supersampling) and downsamples with LANCZOS for razor-sharp edges.
Output: assets/command-icon.png
"""

import math
import os
from PIL import Image, ImageDraw, ImageFilter

SIZE = 512
SCALE = 4
W = H = SIZE * SCALE  # 2048x2048


def lerp(a: float, b: float, t: float) -> float:
    return a + (b - a) * t


def lerp_color(c1, c2, t: float):
    return tuple(int(round(lerp(a, b, t))) for a, b in zip(c1, c2))


def make_vertical_gradient(w: int, h: int, top_rgba, bot_rgba) -> Image.Image:
    grad = Image.new("RGBA", (w, h))
    # Fast scanline paste via 1xH strip resized to WxH
    strip = Image.new("RGBA", (1, h))
    px = strip.load()
    for y in range(h):
        t = y / max(1, h - 1)
        px[0, y] = lerp_color(top_rgba, bot_rgba, t)
    grad = strip.resize((w, h), Image.Resampling.BILINEAR)
    return grad


def make_diagonal_gradient(w: int, h: int, c_tl, c_mid, c_br) -> Image.Image:
    # Render at 256x256 and upsample smoothly (gradient is smooth, 64x faster)
    gw = gh = 256
    small = Image.new("RGBA", (gw, gh))
    px = small.load()
    denom = max(1, (gw - 1) + (gh - 1))
    for y in range(gh):
        for x in range(gw):
            t = (x + y) / denom
            if t < 0.55:
                col = lerp_color(c_tl, c_mid, t / 0.55)
            else:
                col = lerp_color(c_mid, c_br, (t - 0.55) / 0.45)
            px[x, y] = col
    return small.resize((w, h), Image.Resampling.BICUBIC)


def shield_polygon(cx: float, cy: float, width: float, height: float, steps: int = 56):
    """Build a bold, symmetrical cryptographic security shield contour."""
    pts = []
    top_y = cy - height * 0.48
    shoulder_y = cy - height * 0.34
    mid_y = cy + height * 0.05
    bottom_y = cy + height * 0.50
    half_w = width * 0.50

    for i in range(steps + 1):
        t = i / steps
        x = lerp(cx, cx + half_w, t)
        y = lerp(top_y, shoulder_y, t ** 1.25)
        pts.append((x, y))

    for i in range(1, steps // 2 + 1):
        t = i / (steps // 2)
        x = lerp(cx + half_w, cx + half_w * 0.95, t)
        y = lerp(shoulder_y, mid_y, t)
        pts.append((x, y))

    p0 = (cx + half_w * 0.95, mid_y)
    p1 = (cx + half_w * 0.87, cy + height * 0.31)
    p2 = (cx + half_w * 0.40, cy + height * 0.44)
    p3 = (cx, bottom_y)
    for i in range(1, steps + 1):
        t = i / steps
        mt = 1 - t
        x = mt**3 * p0[0] + 3 * mt**2 * t * p1[0] + 3 * mt * t**2 * p2[0] + t**3 * p3[0]
        y = mt**3 * p0[1] + 3 * mt**2 * t * p1[1] + 3 * mt * t**2 * p2[1] + t**3 * p3[1]
        pts.append((x, y))

    right_count = len(pts)
    for i in range(right_count - 2, 0, -1):
        rx, ry = pts[i]
        pts.append((2 * cx - rx, ry))

    return pts


def draw_spark(draw: ImageDraw.ImageDraw, cx: float, cy: float, outer_r: float, inner_r: float, fill):
    """Draw a crisp 4-point AI star/spark."""
    pts = []
    for k in range(8):
        ang = math.radians(-90 + k * 45)
        r = outer_r if k % 2 == 0 else inner_r
        pts.append((cx + r * math.cos(ang), cy + r * math.sin(ang)))
    draw.polygon(pts, fill=fill)


def draw_rounded_mask(w: int, h: int, radius: int) -> Image.Image:
    mask = Image.new("L", (w, h), 0)
    d = ImageDraw.Draw(mask)
    d.rounded_rectangle([0, 0, w - 1, h - 1], radius=radius, fill=255)
    return mask


def main():
    assets_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "assets"))
    os.makedirs(assets_dir, exist_ok=True)
    out_path = os.path.join(assets_dir, "command-icon.png")

    # 1. Transparent RGBA canvas
    canvas = Image.new("RGBA", (W, H), (0, 0, 0, 0))

    # 2. Deep midnight obsidian-indigo rounded square tile (Raycast Store native aesthetic)
    bg = make_vertical_gradient(W, H, (17, 22, 54, 255), (7, 10, 24, 255))

    # Ambient electric violet + cyan + emerald radial glow
    glow = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    gdraw = ImageDraw.Draw(glow)
    gdraw.ellipse([W * 0.06, H * 0.04, W * 0.76, H * 0.72], fill=(139, 92, 246, 95))
    gdraw.ellipse([W * 0.28, H * 0.30, W * 0.94, H * 0.92], fill=(34, 211, 238, 78))
    gdraw.ellipse([W * 0.34, H * 0.56, W * 0.86, H * 0.98], fill=(16, 185, 129, 55))
    glow = glow.filter(ImageFilter.GaussianBlur(radius=180))
    bg = Image.alpha_composite(bg, glow)

    # Subtle circuit grid lines
    grid = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    gr = ImageDraw.Draw(grid)
    step = 128
    for pos in range(step, W, step):
        gr.line([(pos, 0), (pos, H)], fill=(148, 163, 184, 16), width=3)
        gr.line([(0, pos), (W, pos)], fill=(148, 163, 184, 16), width=3)
    bg = Image.alpha_composite(bg, grid)

    # Clip tile to crisp macOS/Raycast rounded squircle
    bg_mask = draw_rounded_mask(W, H, radius=420)
    canvas.paste(bg, (0, 0), bg_mask)

    # Subtle luminous outer rim
    rim_layer = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    ImageDraw.Draw(rim_layer).rounded_rectangle(
        [20, 20, W - 21, H - 21],
        radius=404,
        outline=(129, 140, 248, 96),
        width=18,
    )
    canvas = Image.alpha_composite(canvas, rim_layer)

    # 3. Outer glowing cryptographic shield shadow
    cx, cy = W * 0.5, H * 0.51
    outer_pts = shield_polygon(cx, cy, width=1320, height=1520)

    shadow = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    ImageDraw.Draw(shadow).polygon(outer_pts, fill=(99, 102, 241, 130))
    shadow = shadow.filter(ImageFilter.GaussianBlur(radius=88))
    canvas = Image.alpha_composite(canvas, shadow)

    # 4. Outer metallic Violet -> Cyan -> Emerald gradient shield frame
    shield_grad = make_diagonal_gradient(
        W,
        H,
        (167, 139, 250, 255),  # Electric Violet
        (34, 211, 238, 255),   # Vivid Cyan
        (52, 211, 153, 255),   # Emerald Privacy Green
    )
    outer_mask = Image.new("L", (W, H), 0)
    ImageDraw.Draw(outer_mask).polygon(outer_pts, fill=255)
    shield_layer = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    shield_layer.paste(shield_grad, (0, 0), outer_mask)
    canvas = Image.alpha_composite(canvas, shield_layer)

    # Left-side glass specular sheen across shield
    sheen_mask = Image.new("L", (W, H), 0)
    ImageDraw.Draw(sheen_mask).polygon(outer_pts, fill=255)
    right_cut = Image.new("L", (W, H), 255)
    ImageDraw.Draw(right_cut).rectangle([int(cx), 0, W, H], fill=0)
    sheen_mask = Image.composite(sheen_mask, Image.new("L", (W, H), 0), right_cut)
    sheen_layer = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    sheen_layer.paste(Image.new("RGBA", (W, H), (255, 255, 255, 38)), (0, 0), sheen_mask)
    canvas = Image.alpha_composite(canvas, sheen_layer)

    # 5. Inner deep obsidian shield face
    inner_pts = shield_polygon(cx, cy + 8, width=1120, height=1310)
    inner_grad = make_vertical_gradient(W, H, (17, 24, 52, 255), (8, 12, 28, 255))
    inner_mask = Image.new("L", (W, H), 0)
    ImageDraw.Draw(inner_mask).polygon(inner_pts, fill=255)
    inner_layer = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    inner_layer.paste(inner_grad, (0, 0), inner_mask)
    canvas = Image.alpha_composite(canvas, inner_layer)

    # 6. Center Emblem: Privacy Padlock + Raycast Command Bar (`>_`) + AI Spark
    lock_cx = cx
    lock_body_w = 640
    lock_body_h = 460
    lock_body_top = cy - 42
    lock_body_bot = lock_body_top + lock_body_h
    lock_body_left = lock_cx - lock_body_w / 2
    lock_body_right = lock_cx + lock_body_w / 2

    # Soft cyan-emerald aura behind padlock
    emblem_glow = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    eg = ImageDraw.Draw(emblem_glow)
    eg.rounded_rectangle(
        [lock_body_left - 24, lock_body_top - 24, lock_body_right + 24, lock_body_bot + 24],
        radius=120,
        fill=(34, 211, 238, 105),
    )
    emblem_glow = emblem_glow.filter(ImageFilter.GaussianBlur(radius=64))
    canvas = Image.alpha_composite(canvas, emblem_glow)

    # Padlock Shackle (crisp thick U-arch above body)
    shackle_r_out = 210
    shackle_thick = 66
    shackle_cy = lock_body_top - 10
    shackle_layer = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    sdraw = ImageDraw.Draw(shackle_layer)

    # Draw outer arch + vertical legs, then punch inner hole
    shackle_mask = Image.new("L", (W, H), 0)
    sm = ImageDraw.Draw(shackle_mask)
    sm.pieslice(
        [
            lock_cx - shackle_r_out,
            shackle_cy - shackle_r_out - 54,
            lock_cx + shackle_r_out,
            shackle_cy + shackle_r_out - 54,
        ],
        start=180,
        end=360,
        fill=255,
    )
    sm.rectangle(
        [lock_cx - shackle_r_out, shackle_cy - 54, lock_cx + shackle_r_out, lock_body_top + 48],
        fill=255,
    )
    r_in = shackle_r_out - shackle_thick
    sm.pieslice(
        [
            lock_cx - r_in,
            shackle_cy - r_in - 54,
            lock_cx + r_in,
            shackle_cy + r_in - 54,
        ],
        start=180,
        end=360,
        fill=0,
    )
    sm.rectangle(
        [lock_cx - r_in, shackle_cy - 54, lock_cx + r_in, lock_body_top + 48],
        fill=0,
    )

    shackle_grad = make_vertical_gradient(W, H, (248, 250, 252, 255), (148, 163, 184, 255))
    shackle_layer.paste(shackle_grad, (0, 0), shackle_mask)
    canvas = Image.alpha_composite(canvas, shackle_layer)

    # Padlock Body (bright silver-white to ice-slate gradient)
    body_mask = Image.new("L", (W, H), 0)
    ImageDraw.Draw(body_mask).rounded_rectangle(
        [lock_body_left, lock_body_top, lock_body_right, lock_body_bot],
        radius=104,
        fill=255,
    )
    body_grad = make_vertical_gradient(W, H, (248, 250, 252, 255), (203, 213, 225, 255))
    body_layer = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    body_layer.paste(body_grad, (0, 0), body_mask)
    canvas = Image.alpha_composite(canvas, body_layer)

    # Dark Command-Bar Cutout Screen inside the Padlock Body
    draw = ImageDraw.Draw(canvas)
    pad_x = 76
    pad_y = 84
    bar_box = [
        lock_body_left + pad_x,
        lock_body_top + pad_y,
        lock_body_right - pad_x,
        lock_body_bot - pad_y,
    ]
    draw.rounded_rectangle(
        bar_box,
        radius=58,
        fill=(11, 17, 36, 255),
        outline=(56, 189, 248, 180),
        width=12,
    )

    # Inside the Command Bar: glowing Cyan `>` chevron + glowing Emerald `_` privacy bar
    bar_cy = (bar_box[1] + bar_box[3]) / 2
    chev_x = bar_box[0] + 92
    chev_pts = [
        (chev_x - 30, bar_cy - 68),
        (chev_x + 48, bar_cy),
        (chev_x - 30, bar_cy + 68),
    ]
    draw.line(chev_pts, fill=(34, 211, 238, 255), width=40, joint="curve")
    for px_c, py_c in chev_pts:
        r_cap = 20
        draw.ellipse([px_c - r_cap, py_c - r_cap, px_c + r_cap, py_c + r_cap], fill=(34, 211, 238, 255))

    # Glowing Emerald Command Bar / Redaction Pill (`_`)
    pill_left = chev_x + 104
    pill_right = bar_box[2] - 74
    pill_h = 44
    draw.rounded_rectangle(
        [pill_left, bar_cy + 26, pill_right, bar_cy + 26 + pill_h],
        radius=22,
        fill=(52, 211, 153, 255),
    )

    # Crisp 4-point Violet-White AI Spark in upper-right corner of the Command Bar
    spark_cx = pill_right - 44
    spark_cy = bar_cy - 44
    draw_spark(draw, spark_cx, spark_cy, outer_r=54, inner_r=17, fill=(196, 181, 253, 255))

    # Three subtle status indicator dots along the lower shield point (Redactor / MCP / Suite)
    dot_y = lock_body_bot + 116
    dot_specs = [
        (cx - 104, dot_y, (167, 139, 250, 255)),  # Violet
        (cx, dot_y + 34, (34, 211, 238, 255)),    # Cyan
        (cx + 104, dot_y, (52, 211, 153, 255)),   # Emerald
    ]
    for dx, dy, col in dot_specs:
        r_dot = 26
        draw.ellipse([dx - r_dot, dy - r_dot, dx + r_dot, dy + r_dot], fill=col)

    # Downsample 4x -> 512x512 RGBA with LANCZOS for crisp anti-aliasing
    final_img = canvas.resize((SIZE, SIZE), Image.Resampling.LANCZOS)
    final_img.save(out_path, format="PNG", optimize=True)
    print(
        f"Generated {out_path} ({final_img.size[0]}x{final_img.size[1]}, mode={final_img.mode}, {os.path.getsize(out_path)} bytes)"
    )


if __name__ == "__main__":
    main()
