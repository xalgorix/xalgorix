"""Trace the Xalgorix mark (a logo PNG's alpha) into one SVG path in a 0-100 box.

    pip install potracer numpy pillow
    python3 scripts/banners/trace_mark.py assets/logo.png scripts/banners/mark.path
"""
import sys
import numpy as np
import potrace
from PIL import Image

src, out = sys.argv[1], sys.argv[2]
im = Image.open(src).convert("RGBA")
a = np.array(im)[:, :, 3]
ys, xs = np.where(a > 128)
x0, x1, y0, y1 = xs.min(), xs.max(), ys.min(), ys.max()
crop = a[y0 : y1 + 1, x0 : x1 + 1] > 128
h, w = crop.shape
side = max(w, h)
pad = np.zeros((side, side), bool)
pad[(side - h) // 2 : (side - h) // 2 + h, (side - w) // 2 : (side - w) // 2 + w] = crop
bmp = potrace.Bitmap(~pad)
plist = bmp.trace(turdsize=8, alphamax=0.9, opticurve=True, opttolerance=0.15)
s = 100.0 / side
f = lambda p: f"{p.x * s:.2f} {p.y * s:.2f}"
parts = []
for curve in plist:
    parts.append(f"M{f(curve.start_point)}")
    for seg in curve.segments:
        if seg.is_corner:
            parts.append(f"L{f(seg.c)}L{f(seg.end_point)}")
        else:
            parts.append(f"C{f(seg.c1)} {f(seg.c2)} {f(seg.end_point)}")
    parts.append("Z")
d = "".join(parts)
open(out, "w").write(d)
print(len(plist), "curves", len(d), "chars")
