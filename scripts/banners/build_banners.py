"""Draw the README pictures (run render.py, which calls this).

Outputs (into OUT_DIR):
  hero-{dark,light}.svg         animated README header, 1280 wide
  hero-phone-{dark,light}.svg   the same story, stacked for narrow screens
  button-*-{dark,light}.svg     link buttons
  social-preview.svg, banner.svg  static sources for the PNGs

Style: the dashboard's own look. Black or near-white surfaces, hairline
borders, ink buttons, Geist. Red only marks what is broken. No gradients,
glow or texture.

Motion: the header plays its story once and then stays still. The finished
state is the resting state, so a viewer without animation, or with reduced
motion switched on, sees the whole picture straight away.
"""
import base64
import io
import pathlib
import sys

from fontTools import subset
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTFont
from fontTools.varLib import instancer

FONT_DIR = pathlib.Path(sys.argv[1])
MARK_D = pathlib.Path(sys.argv[2]).read_text().strip()
OUT_DIR = pathlib.Path(sys.argv[3])
OUT_DIR.mkdir(parents=True, exist_ok=True)

SANS = FONT_DIR / "geist-latin.woff2"  # Geist, SIL OFL 1.1 (fonts/OFL.txt)
MONO = FONT_DIR / "geist-mono-latin.woff2"

# The values in webui/src/styles.css.
PAL = {
    "dark": dict(
        bg="#000000", card="#0a0a0a", line="#1f1f1f", outline="#2e2e2e",
        text="#ededed", muted="#a1a1a1", brand="#e0244a",
        ink="#ededed", on_ink="#0a0a0a",
        red="#e5484d", red_bg="#2a0f11", red_fg="#ff8a8f", green="#62c073",
    ),
    "light": dict(
        bg="#fafafa", card="#ffffff", line="#e6e6e6", outline="#dcdcdc",
        text="#171717", muted="#4d4d4d", brand="#d70f3c",
        ink="#171717", on_ink="#ffffff",
        red="#c62f35", red_bg="#ffecee", red_fg="#b5141f", green="#0f6b2f",
    ),
}

# ---------------------------------------------------------------- fonts ----
_static = {}


def static_font(path, wght):
    key = (path, wght)
    if key not in _static:
        _static[key] = instancer.instantiateVariableFont(TTFont(path), {"wght": wght})
    return _static[key]


def measure(s, size, wght=400, mono=False, tracking=0.0):
    f = static_font(MONO if mono else SANS, wght)
    cmap, hmtx, upm = f.getBestCmap(), f["hmtx"], f["head"].unitsPerEm
    width = sum(hmtx[cmap[ord(ch)]][0] for ch in s) * size / upm
    return width + tracking * size * max(len(s) - 1, 0)


USED = {"sans": set(), "mono": set()}


def font_face(path, family, chars):
    f = TTFont(path)
    opts = subset.Options()
    opts.flavor = "woff2"
    opts.layout_features = ["kern", "calt", "tnum"]
    sub = subset.Subsetter(opts)
    sub.populate(text="".join(sorted(chars)) + " ")
    sub.subset(f)
    buf = io.BytesIO()
    f.flavor = "woff2"
    f.save(buf)
    b64 = base64.b64encode(buf.getvalue()).decode()
    return (
        f'@font-face{{font-family:"{family}";font-weight:100 900;'
        f'src:url(data:font/woff2;base64,{b64}) format("woff2")}}'
    )


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


# --------------------------------------------------------------- pieces ----
def rect(x, y, w, h, fill, r=0, stroke=None, extra=""):
    s = f' stroke="{stroke}"' if stroke else ""
    rx = f' rx="{r}"' if r else ""
    return f'<rect x="{x:g}" y="{y:g}" width="{w:g}" height="{h:g}"{rx} fill="{fill}"{s}{extra}/>'


def mark(x, y, size, fill):
    return (
        f'<path transform="translate({x} {y}) scale({size / 100:.4f})" fill="{fill}" '
        f'fill-rule="evenodd" d="{MARK_D}"/>'
    )


def text(x, y, s, size, fill, wght=400, mono=False, end=False, tracking=0):
    USED["mono" if mono else "sans"].update(s)
    a = ' text-anchor="end"' if end else ""
    t = f' letter-spacing="{tracking}em"' if tracking else ""
    cls = "m" if mono else "s"
    return (
        f'<text class="{cls}" x="{x:.1f}" y="{y:.1f}" font-size="{size}" font-weight="{wght}" '
        f'fill="{fill}"{a}{t}>{esc(s)}</text>'
    )


def outlined(x, y, s, size, fill, wght):
    """Text as a path, for the small pictures that should not carry a font."""
    f = static_font(SANS, wght)
    cmap, glyphs, hmtx = f.getBestCmap(), f.getGlyphSet(), f["hmtx"]
    k = size / f["head"].unitsPerEm
    d = []
    for ch in s:
        pen = SVGPathPen(glyphs, ntos=lambda v: f"{v:.2f}".rstrip("0").rstrip("."))
        glyphs[cmap[ord(ch)]].draw(TransformPen(pen, (k, 0, 0, -k, x, y)))
        d.append(pen.getCommands())
        x += hmtx[cmap[ord(ch)]][0] * k
    return f'<path fill="{fill}" d="{"".join(d)}"/>'


def tick(x, y, size, stroke):
    return (
        f'<path d="M{x} {y - size * .3:.1f}l{size * .3:.1f} {size * .3:.1f}l{size * .55:.1f} {-size * .6:.1f}" '
        f'fill="none" stroke="{stroke}" stroke-width="{size * .13:.1f}" stroke-linecap="round" stroke-linejoin="round"/>'
    )


def step(kind, at, body):
    """Play `body` once, `at` seconds in. Kinds: in (arrive), wipe, lit, grow."""
    return f'<g class="{kind}" style="animation-delay:{at:g}s">{body}</g>'


CSS = (
    ".s{font-family:Geist,system-ui,sans-serif}.m{font-family:'Geist Mono',ui-monospace,monospace}"
    "@keyframes in{from{opacity:0;transform:translateY(8px)}}"
    "@keyframes wipe{from{transform:scaleX(0)}}"
    "@keyframes grow{from{transform:scaleY(0)}}"
    "@keyframes lit{from{opacity:.4}}"
    ".in{animation:in .5s cubic-bezier(.16,1,.3,1) both}"
    ".wipe{animation:wipe .6s cubic-bezier(.16,1,.3,1) both;transform-box:fill-box;transform-origin:left}"
    ".grow{animation:grow .7s cubic-bezier(.16,1,.3,1) both;transform-box:fill-box;transform-origin:top}"
    ".lit{animation:lit .4s ease-out both}"
    "@media (prefers-reduced-motion:reduce){*{animation:none!important}}"
)

HEADLINE = ("Find what matters.", "Prove what breaks.")
REQUEST = "GET /api/invoices/1043"
REPLY = ("200 OK", '"id": 1043,', '"owner": "bob@birch.example",', '"total": "$18,400.00"')
OTHERS = (("1044", "dana@cedar.example"), ("1045", "lee@maple.example"), ("1046", "omar@aspen.example"))
STEPS = (
    ("Found", "Alice changes one digit and gets Bob's invoice."),
    ("Exploited", "The same request reads every other customer's."),
    ("Re-tested", "A separate verifier repeats it on its own."),
)
RESULT = "Any signed-in user can read every invoice"
PROOF = "Verified, with the request to replay and the fix"
# When each part of the story starts, in seconds.
AT = dict(reply=0.5, leak=1.4, step=(1.6, 2.7, 4.0), others=2.8, result=5.0)


def result(x, y, p, fs, small):
    """Severity, title and proof line of the finished finding."""
    dot = small * 0.28
    sev = f'<circle cx="{x + dot:.1f}" cy="{y - small * .34:.1f}" r="{dot:.1f}" fill="{p["red"]}"/>'
    sev += text(x + small * 0.95, y, "Critical", small, p["red_fg"], 500)
    sev += text(x + small * 0.95 + measure("Critical", small, 500) + small * 0.6, y, "CVSS 9.1", small, p["muted"])
    title = text(x, y + fs * 1.55, RESULT, fs, p["text"], 500, tracking=-0.01)
    proof = tick(x, y + fs * 1.55 + small * 1.72, small, p["green"])
    proof += text(x + small * 1.25, y + fs * 1.55 + small * 1.75, PROOF, small, p["green"])
    return step("in", AT["result"], sev + title) + step("in", AT["result"] + 0.35, proof)


def hero(p):
    W, H, L = 1280, 764, 64
    o = [rect(0.5, 0.5, W - 1, H - 1, p["bg"], 16, p["line"])]
    o.append(mark(L, 54, 44, p["brand"]))
    o.append(text(L + 58, 85, "Xalgorix", 27, p["text"], 600, tracking=-0.02))
    o.append(text(W - L, 84, "The open-source AI pentester", 21, p["muted"], end=True))
    for i, line in enumerate(HEADLINE):
        o.append(text(L - 4, 212 + i * 90, line, 90, p["text"], 600, tracking=-0.05))

    # ---- the finding: what was sent and what came back
    x, y, w, h = L, 356, W - 2 * L, 344
    split = x + 640
    o.append(rect(x, y, w, h, p["card"], 12, p["line"]))
    o.append(text(x + 24, y + 38, REQUEST, 19, p["text"], mono=True))
    o.append(text(split - 24, y + 38, "signed in as Alice", 18, p["muted"], end=True))
    o.append(rect(x, y + 60, split - x, 1, p["line"]))
    top = y + 60
    leak = rect(x + 1, top + 78, split - x - 1, 68, p["red_bg"])
    o.append(step("wipe", AT["leak"], leak))
    o.append(step("in", AT["leak"] + 0.2, text(split - 24, top + 118, "Not Alice", 18, p["red_fg"], 500, end=True)))
    for i, line in enumerate(REPLY):
        fill = p["red_fg"] if i > 1 else p["text"] if i == 0 else p["muted"]
        o.append(step("in", AT["reply"] + i * 0.08, text(x + 24, top + 36 + i * 32, line, 19, fill, mono=True)))
    o.append(rect(x, top + 160, split - x, 1, p["line"]))
    for i, (num, who) in enumerate(OTHERS):
        row = text(x + 24, top + 194 + i * 32, f"GET /api/invoices/{num}", 19, p["muted"], mono=True)
        row += text(split - 24, top + 194 + i * 32, who, 19, p["red_fg"], mono=True, end=True)
        o.append(step("in", AT["others"] + i * 0.14, row))

    # ---- how it was proven
    o.append(rect(split, y, 1, h, p["line"]))
    for i, (name, line) in enumerate(STEPS):
        sy = y + i * 72
        o.append(step("grow", AT["step"][i], rect(split - 1, sy + (1 if i == 0 else 0), 3, 72, p["text"])))
        body = text(split + 28, sy + 32, name, 20, p["text"], 500) + text(split + 28, sy + 57, line, 18, p["muted"])
        o.append(step("lit", AT["step"][i], body))
        o.append(rect(split + 3, sy + 72, x + w - split - 3, 1, p["line"]))
    o.append(result(split + 28, y + 252, p, 21, 18))
    return W, H, "".join(o)


def hero_phone(p):
    W, L = 720, 36
    o = [mark(L, 40, 52, p["brand"]), text(L + 68, 77, "Xalgorix", 32, p["text"], 600, tracking=-0.02)]
    for i, line in enumerate(HEADLINE):
        o.append(text(L - 3, 192 + i * 76, line, 77, p["text"], 600, tracking=-0.05))
    o.append(text(L, 326, "The open-source AI pentester", 28, p["muted"]))

    x, y, w = L, 372, W - 2 * L
    panel = len(o)
    o.append(text(x + 26, y + 50, REQUEST, 26, p["text"], mono=True))
    o.append(text(x + w - 26, y + 50, "as Alice", 25, p["muted"], end=True))
    o.append(rect(x, y + 78, w, 1, p["line"]))
    top = y + 78
    o.append(step("wipe", AT["leak"], rect(x + 1, top + 20, w - 2, 96, p["red_bg"])))
    for i, line in enumerate(REPLY[2:]):
        o.append(step("in", AT["reply"] + i * 0.08, text(x + 26, top + 58 + i * 42, line, 26, p["red_fg"], mono=True)))
    o.append(step("in", AT["leak"] + 0.2, text(x + w - 26, top + 100, "Not Alice", 25, p["red_fg"], 500, end=True)))
    o.append(rect(x, top + 136, w, 1, p["line"]))
    sy = top + 136
    for i, (name, line) in enumerate(STEPS):
        o.append(step("grow", AT["step"][i], rect(x - 1, sy, 4, 102, p["text"])))
        body = text(x + 26, sy + 44, name, 28, p["text"], 500) + text(x + 26, sy + 80, line, 25, p["muted"])
        o.append(step("lit", AT["step"][i], body))
        sy += 102
        o.append(rect(x, sy, w, 1, p["line"]))
    o.append(result(x + 26, sy + 48, p, 28, 25))
    bottom = sy + 158
    o.insert(panel, rect(x, y, w, bottom - y, p["card"], 14, p["line"]))
    H = bottom + L
    o.insert(0, rect(0.5, 0.5, W - 1, H - 1, p["bg"], 20, p["line"]))
    return W, H, "".join(o)


def svg(W, H, body, label, css=""):
    style = f"<style>{css}</style>" if css else ""
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W:g} {H:g}" width="{W:g}" height="{H:g}" '
        f'role="img" aria-label="{esc(label)}">{style}{body}</svg>'
    )


BUTTONS = {
    "quick-start": ("Quick start", True),
    "docs": ("Read the docs", False),
    "cloud": ("Try it in the cloud", False),
    "cloud-scan": ("Start a cloud scan", True),
    "sample-report": ("See a sample report", False),
    "watch-setup": ("Watch the setup guide", False),
}


def button(label, main, p):
    size, H = 15, 40
    tw = measure(label, size, 500)
    W = round(tw + 36)
    fill, stroke, fg = (p["ink"], p["ink"], p["on_ink"]) if main else (p["card"], p["outline"], p["text"])
    body = rect(0.5, 0.5, W - 1, H - 1, fill, 19.5, stroke)
    return svg(W, H, body + outlined((W - tw) / 2, 25.3, label, size, fg, 500), label)


def social():
    p = PAL["dark"]
    W, H, L = 1280, 640, 88
    o = [rect(0, 0, W, H, p["bg"]), mark(L, 76, 56, p["brand"])]
    o.append(text(L + 74, 116, "Xalgorix", 34, p["text"], 600, tracking=-0.02))
    for i, line in enumerate(HEADLINE):
        o.append(text(L - 5, 282 + i * 108, line, 108, p["text"], 600, tracking=-0.05))
    o.append(text(L, 458, "The open-source AI pentester. A second agent re-tests every finding.", 28, p["muted"]))
    o.append(rect(L, 516, W - 2 * L, 1, p["line"]))
    o.append(text(L, 568, "github.com/xalgorix/xalgorix", 24, p["muted"], mono=True))
    o.append(text(W - L, 568, "Self-hosted, Apache-2.0", 24, p["muted"], end=True))
    return W, H, "".join(o)


def banner():
    p = PAL["dark"]
    W, H, L = 1086, 362, 56  # rendered at 2x
    o = [rect(0, 0, W, H, p["bg"]), mark(L, 46, 36, p["brand"])]
    o.append(text(L + 48, 72, "Xalgorix", 22, p["text"], 600, tracking=-0.02))
    for i, line in enumerate(HEADLINE):
        o.append(text(L - 3, 172 + i * 72, line, 72, p["text"], 600, tracking=-0.05))
    o.append(text(L, 304, "The open-source AI pentester", 20, p["muted"]))
    o.append(text(W - L, 304, "Self-hosted, Apache-2.0", 20, p["muted"], end=True))
    return W, H, "".join(o)


# ----------------------------------------------------------------- build ---
STORY = (
    "Xalgorix, the open-source AI pentester. Example: signed in as Alice, a request for invoice 1043 returns "
    "Bob's. The agent exploits it, a separate verifier repeats it, and it is reported as critical and verified."
)
pictures = {}
for theme, p in PAL.items():
    pictures[f"hero-{theme}"] = (*hero(p), STORY)
    pictures[f"hero-phone-{theme}"] = (*hero_phone(p), STORY)
    for name, (label, main) in BUTTONS.items():
        (OUT_DIR / f"button-{name}-{theme}.svg").write_text(button(label, main, p))
pictures["social-preview"] = (*social(), "Xalgorix")
pictures["banner"] = (*banner(), "Xalgorix")

css = font_face(SANS, "Geist", USED["sans"]) + font_face(MONO, "Geist Mono", USED["mono"]) + CSS
for name, (W, H, body, label) in pictures.items():
    (OUT_DIR / f"{name}.svg").write_text(svg(W, H, body, label, css))
for f in sorted(OUT_DIR.glob("*.svg")):
    print(f.name, f.stat().st_size)
