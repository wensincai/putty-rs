#!/usr/bin/env python3
"""Generate the dmg drag-to-install background (720x420 PNG) in Chinese.

Requires Pillow (`python3 -m pip install Pillow`) and a macOS Chinese font.
The generated background.png is committed, so end users only need Pillow if
they want to regenerate the image.

Layout is tuned for the Finder icon-view window created by dmgbuild:
app icon at left, Applications at right, drag arrow between them.
"""

import os
import sys

from PIL import Image, ImageDraw, ImageFont

W, H = 720, 420

FONT_CANDIDATES = [
    "/System/Library/Fonts/Hiragino Sans GB.ttc",
    "/System/Library/Fonts/STHeiti Medium.ttc",
    "/System/Library/Fonts/PingFang.ttc",
    "/Library/Fonts/Hiragino Sans GB.ttc",
]


def load_font(size, bold=False):
    for path in FONT_CANDIDATES:
        if os.path.exists(path):
            try:
                return ImageFont.truetype(path, size, index=0)
            except OSError:
                continue
    if bold:
        print("warning: Chinese font not found, text may not render", file=sys.stderr)
    return ImageFont.load_default()


def draw_centered(draw, text, cx, y, font, fill):
    box = draw.textbbox((0, 0), text, font=font)
    draw.text((cx - (box[2] - box[0]) / 2 - box[0], y), text, font=font, fill=fill)


img = Image.new("RGB", (W, H))
draw = ImageDraw.Draw(img, "RGBA")

# ---- background gradient ---------------------------------------------------
for y in range(H):
    t = y / H
    c = (int(0.12 * 255 * (1 - t) + 0.06 * 255 * t),
         int(0.16 * 255 * (1 - t) + 0.09 * 255 * t),
         int(0.23 * 255 * (1 - t) + 0.14 * 255 * t))
    draw.line([(0, y), (W, y)], fill=c)

# dot grid
for gx in range(20, W, 28):
    for gy in range(20, H, 28):
        draw.rectangle([gx, gy, gx + 1, gy + 1], fill=(77, 97, 122, 56))

WHITE = (240, 245, 250)
GREEN = (74, 227, 138)
GREY = (158, 179, 204)

draw.text((40, 25), "putty-rs", font=load_font(54), fill=WHITE)
draw.text((42, 88), "SSH / SFTP 客户端", font=load_font(22), fill=GREEN)

# drag arrow between the two icon slots
draw.line([(295, 185), (435, 185)], fill=GREEN, width=3)
draw.line([(413, 171), (435, 185)], fill=GREEN, width=3)
draw.line([(413, 199), (435, 185)], fill=GREEN, width=3)
draw_centered(draw, "拖拽到「应用程序」完成安装", 365, 210,
              load_font(21), GREY)

# labels under the two main icon slots
draw_centered(draw, "putty-rs.app", 155, 290, load_font(20), WHITE)
draw_centered(draw, "应用程序", 555, 290, load_font(20), WHITE)

# dashed divider above the Extras row
for x in range(40, W - 40, 8):
    if (x // 8) % 2 == 0:
        draw.line([(x, 330), (x + 4, 330)], fill=(89, 115, 148))

draw_centered(draw, "额外内容 / 命令行工具与文档", 360, 352,
              load_font(18), GREY)

dest = sys.argv[1] if len(sys.argv) > 1 else "background.png"
os.makedirs(os.path.dirname(os.path.abspath(dest)), exist_ok=True)
img.save(dest, "PNG", optimize=True)
print(f"wrote {dest} ({os.path.getsize(dest)} bytes)")
