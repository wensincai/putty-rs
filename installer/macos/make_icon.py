#!/usr/bin/env python3
"""Generate the putty-rs macOS app icon (1024x1024 PNG) with the Python stdlib.

No third-party modules: pixels are rasterised at 2x and box-filtered down for
anti-aliasing, then encoded as a PNG using zlib + struct.  The output is fed
to `iconutil` (via sips) by package-macos.sh to produce AppIcon.icns.
"""

import math
import os
import struct
import sys
import zlib

SIZE = 1024
SS = 2                      # supersampling factor
W = SIZE * SS

# ---- palette ---------------------------------------------------------------
BG_TOP = (0x1E, 0x3A, 0x5F)      # slate blue
BG_BOTTOM = (0x0D, 0x1B, 0x2A)   # near-black navy
WINDOW = (0x0B, 0x11, 0x1A)      # terminal interior
TITLE = (0x25, 0x2E, 0x3D)
PROMPT = (0x4A, 0xE3, 0x8A)      # terminal green
CURSOR = (0x7C, 0xF5, 0xA8)
DOT = [(0xFF, 0x5F, 0x56), (0xFF, 0xBD, 0x2E), (0x2E, 0xC8, 0x5B)]
WHITE = (0xE8, 0xEE, 0xF5)


def lerp(a, b, t):
    return tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))


canvas = bytearray(W * W * 4)


def put(x, y, rgb, alpha=255):
    if 0 <= x < W and 0 <= y < W:
        i = (y * W + x) * 4
        if alpha == 255:
            canvas[i] = rgb[0]
            canvas[i + 1] = rgb[1]
            canvas[i + 2] = rgb[2]
            canvas[i + 3] = 255
        else:
            a = alpha / 255.0
            canvas[i] = int(canvas[i] * (1 - a) + rgb[0] * a)
            canvas[i + 1] = int(canvas[i + 1] * (1 - a) + rgb[1] * a)
            canvas[i + 2] = int(canvas[i + 2] * (1 - a) + rgb[2] * a)
            canvas[i + 3] = max(canvas[i + 3], alpha)


def rounded_rect(x0, y0, x1, y1, r, color_fn, alpha=255):
    """Fill a rounded rectangle; color_fn(x, y) -> rgb."""
    for y in range(int(y0), int(y1)):
        for x in range(int(x0), int(x1)):
            cx = min(max(x + 0.5, x0 + r), x1 - r)
            cy = min(max(y + 0.5, y0 + r), y1 - r)
            dx, dy = x + 0.5 - cx, y + 0.5 - cy
            if dx * dx + dy * dy <= r * r:
                put(x, y, color_fn(x, y), alpha)


def disc(cx, cy, radius, color):
    r2 = radius * radius
    for y in range(int(cy - radius), int(cy + radius) + 1):
        for x in range(int(cx - radius), int(cx + radius) + 1):
            if (x + 0.5 - cx) ** 2 + (y + 0.5 - cy) ** 2 <= r2:
                put(x, y, color)


def thick_line(x0, y0, x1, y1, width, color):
    """Draw a line as a swept disc; good enough for the > glyph."""
    steps = int(math.hypot(x1 - x0, y1 - y0) / (width * 0.4)) + 1
    for i in range(steps + 1):
        t = i / steps
        disc(int(x0 + (x1 - x0) * t), int(y0 + (y1 - y0) * t),
             width / 2, color)


# ---- composition -----------------------------------------------------------
# Rounded-square background with a subtle vertical gradient.
def bg(y):
    t = min(1.0, max(0.0, (y / W - 0.08) / 0.84))
    return lerp(BG_TOP, BG_BOTTOM, t)


rounded_rect(0, 0, W, W, 0.225 * W, lambda x, y: bg(y))

# Window body.
wx0, wy0, wx1, wy1 = 0.14 * W, 0.19 * W, 0.86 * W, 0.81 * W
rounded_rect(wx0, wy0, wx1, wy1, 0.035 * W, lambda x, y: WINDOW)

# Title bar with traffic-light dots.
th = 0.072 * W
rounded_rect(wx0, wy0, wx1, wy0 + th, 0.035 * W, lambda x, y: TITLE)
for i, c in enumerate(DOT):
    disc(wx0 + 0.045 * W + i * 0.042 * W, wy0 + th / 2, 0.0125 * W, c)

# Prompt glyph: ">" followed by a blinking-style cursor block.
by = wy0 + th
cy = by + (wy1 - by) * 0.52
thick_line(0.32 * W, cy - 0.070 * W, 0.43 * W, cy, 0.030 * W, PROMPT)
thick_line(0.43 * W, cy, 0.32 * W, cy + 0.070 * W, 0.030 * W, PROMPT)
rounded_rect(0.49 * W, cy + 0.043 * W, 0.65 * W, cy + 0.079 * W,
             0.006 * W, lambda x, y: CURSOR)

# A faint highlight along the top edge of the window for depth.
for x in range(int(wx0 + 0.05 * W), int(wx1 - 0.05 * W)):
    put(x, int(wy0 + th + 2), WHITE, 18)

# ---- box-filter downsample -------------------------------------------------
out = bytearray(SIZE * SIZE * 4)
for y in range(SIZE):
    for x in range(SIZE):
        acc = [0, 0, 0, 0]
        for dy in range(SS):
            row = ((y * SS + dy) * W + x * SS) * 4
            for dx in range(SS):
                i = row + dx * 4
                for c in range(4):
                    acc[c] += canvas[i + c]
        n = SS * SS
        i = (y * SIZE + x) * 4
        out[i] = acc[0] // n
        out[i + 1] = acc[1] // n
        out[i + 2] = acc[2] // n
        out[i + 3] = acc[3] // n

# ---- PNG encode ------------------------------------------------------------
def chunk(tag, data):
    return (struct.pack(">I", len(data)) + tag + data +
            struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))


raw = bytearray()
for y in range(SIZE):
    raw.append(0)                       # filter: none
    raw.extend(out[y * SIZE * 4:(y + 1) * SIZE * 4])

png = (b"\x89PNG\r\n\x1a\n" +
       chunk(b"IHDR", struct.pack(">IIBBBBB", SIZE, SIZE, 8, 6, 0, 0, 0)) +
       chunk(b"IDAT", zlib.compress(bytes(raw), 9)) +
       chunk(b"IEND", b""))

dest = sys.argv[1] if len(sys.argv) > 1 else "AppIcon.png"
os.makedirs(os.path.dirname(os.path.abspath(dest)), exist_ok=True)
with open(dest, "wb") as f:
    f.write(png)
print(f"wrote {dest} ({len(png)} bytes)")
