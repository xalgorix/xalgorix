"""Build the matte Xalgorix banners (run render.py, which calls this).

Outputs (into OUT_DIR):
  hero-dark.svg, hero-light.svg   animated README hero, 1200x600
  divider.svg                     README section divider, 1200x48
  social-preview.svg / banner.svg static sources for the PNGs

Style: the matte look of xalgorix.com — flat charcoal or bone surfaces,
bone/ink text, one matte red accent, rounded borderless panels, fine grain.
No gradients, glows or grid lines. Text is set in Geist / Geist Mono,
subset and embedded so the SVGs render the same on every machine.
"""
import base64
import io
import pathlib
import sys

from fontTools import subset
from fontTools.ttLib import TTFont
from fontTools.varLib import instancer

FONT_DIR = pathlib.Path(sys.argv[1])
MARK_D = pathlib.Path(sys.argv[2]).read_text().strip()
OUT_DIR = pathlib.Path(sys.argv[3])
OUT_DIR.mkdir(parents=True, exist_ok=True)

SANS = FONT_DIR / "geist-latin.woff2"  # Geist, SIL OFL 1.1 (fonts/OFL.txt)
MONO = FONT_DIR / "geist-mono-latin.woff2"

PAL = {
    "dark": dict(
        bg="#191919", card="#232323", inset="#2F2F2F", line="#333333",
        text="#DAD6CD", muted="#AAA69E", faint="#8F8B84",
        red="#B5383E", red_text="#D77A72", red_tint="#3A1A1B", red_tint_fg="#FF9592",
        green="#86E0B2", green_tint="#15291F", on_red="#F5F0E8",
        grain=0.07, grain_tone=1,
    ),
    "light": dict(
        bg="#F4F3EF", card="#FFFFFF", inset="#EBE9E4", line="#E2DFD8",
        text="#191919", muted="#5F5C57", faint="#8F8B84",
        red="#A8323A", red_text="#8A2930", red_tint="#FFE9EC", red_tint_fg="#B0001F",
        green="#05713A", green_tint="#E6F6EC", on_red="#FBF8F3",
        grain=0.05, grain_tone=0,
    ),
}

# ---------------------------------------------------------------- fonts ----
_static = {}


def static_font(path, wght):
    key = (path, wght)
    if key not in _static:
        f = TTFont(path)
        _static[key] = instancer.instantiateVariableFont(f, {"wght": wght})
    return _static[key]


def measure(text, size, wght=400, mono=False, tracking=0.0):
    f = static_font(MONO if mono else SANS, wght)
    cmap = f.getBestCmap()
    hmtx = f["hmtx"]
    upm = f["head"].unitsPerEm
    w = 0
    for ch in text:
        g = cmap.get(ord(ch)) or cmap.get(ord("?"))
        w += hmtx[g][0]
    return w * size / upm + tracking * size * max(len(text) - 1, 0)


USED_TEXT = set()


def T(s):
    USED_TEXT.update(s)
    return s


def font_face(path, family, chars):
    f = TTFont(path)
    opts = subset.Options()
    opts.flavor = "woff2"
    opts.layout_features = ["kern", "liga", "calt", "tnum"]
    opts.notdef_outline = True
    sub = subset.Subsetter(opts)
    sub.populate(text="".join(sorted(chars)) + " ")
    sub.subset(f)
    buf = io.BytesIO()
    f.flavor = "woff2"
    f.save(buf)
    b64 = base64.b64encode(buf.getvalue()).decode()
    return (
        f'@font-face{{font-family:"{family}";font-weight:100 900;'
        f'src:url(data:font/woff2;base64,{b64}) format("woff2");}}'
    )


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


# --------------------------------------------------------------- pieces ----
def grain_defs(p, uid):
    tone = p["grain_tone"]
    return (
        f'<filter id="grain-{uid}" x="0" y="0" width="100%" height="100%">'
        f'<feTurbulence type="fractalNoise" baseFrequency="0.85" numOctaves="2" stitchTiles="stitch"/>'
        f'<feColorMatrix values="0 0 0 0 {tone}  0 0 0 0 {tone}  0 0 0 0 {tone}  0 0 0 {p["grain"]} 0"/>'
        f"</filter>"
    )


def mark(x, y, size, fill):
    s = size / 100
    return f'<path transform="translate({x} {y}) scale({s:.4f})" fill="{fill}" fill-rule="evenodd" d="{MARK_D}"/>'


def text(x, y, s, size, fill, wght=400, mono=False, anchor=None, tracking=None, cls=None, extra=""):
    fam = "Geist Mono" if mono else "Geist"
    a = f' text-anchor="{anchor}"' if anchor else ""
    tr = f' letter-spacing="{tracking}em"' if tracking else ""
    c = f' class="{cls}"' if cls else ""
    return (
        f'<text x="{x:.1f}" y="{y:.1f}" font-family="{fam}" font-size="{size}" font-weight="{wght}" '
        f'fill="{fill}"{a}{tr}{c}{extra}>{esc(T(s))}</text>'
    )


def pill(x, y, label, p, size=14, h=32, dot=None, fill=None, fg=None, wght=500, mono=False, padx=14):
    fill = fill or p["inset"]
    fg = fg or p["text"]
    tw = measure(label, size, wght, mono)
    dot_w = 14 if dot else 0
    w = padx * 2 + dot_w + tw
    out = [f'<rect x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h}" rx="{h/2}" fill="{fill}"/>']
    tx = x + padx
    if dot:
        out.append(f'<circle cx="{x + padx + 4:.1f}" cy="{y + h/2:.1f}" r="4" fill="{dot}"/>')
        tx += dot_w
    out.append(text(tx, y + h / 2 + size * 0.36, label, size, fg, wght, mono))
    return "".join(out), w


def check_icon(cx, cy, r, bg, fg):
    return (
        f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="{bg}"/>'
        f'<path d="M{cx-r*0.42:.2f} {cy+r*0.02:.2f} L{cx-r*0.1:.2f} {cy+r*0.34:.2f} L{cx+r*0.45:.2f} {cy-r*0.3:.2f}" '
        f'fill="none" stroke="{fg}" stroke-width="{r*0.28:.2f}" stroke-linecap="round" stroke-linejoin="round"/>'
    )


# ------------------------------------------------------------ animation ----
LOOP = 12  # seconds
CSS = []


def visible_during(name, spans, final=True):
    """Keyframes: opacity 1 inside each [a, b] (percent), 0 outside."""
    pts = [(0, 0)]
    for a, b in spans:
        pts += [(max(a - 0.01, 0), 0), (a, 1), (b, 1), (min(b + 0.01, 100), 0)]
    pts.append((100, 0))
    pts.sort()
    frames = " ".join(f"{t:.2f}%{{opacity:{o}}}" for t, o in pts)
    CSS.append(f"@keyframes {name}{{{frames}}}")
    CSS.append(f".{name}{{animation:{name} {LOOP}s linear infinite;opacity:{1 if final else 0}}}")


def hero(theme):
    p = PAL[theme]
    CSS.clear()
    W, H = 1200, 600
    o = []
    o.append(f'<rect width="{W}" height="{H}" rx="28" fill="{p["bg"]}"/>')
    o.append(f'<rect width="{W}" height="{H}" rx="28" filter="url(#grain-{theme})"/>')

    # ---- left: brand + message
    lx = 64
    o.append(mark(lx, 64, 56, p["red"]))
    o.append(text(lx + 70, 104, "Xalgorix", 30, p["text"], 600, tracking=-0.02))
    o.append(text(lx, 206, "Most scanners detect.", 50, p["muted"], 600, tracking=-0.035))
    o.append(text(lx, 264, "Xalgorix proves.", 50, p["text"], 600, tracking=-0.035))
    o.append(text(lx, 314, "Open-source AI pentester. An independent", 18, p["muted"], 400))
    o.append(text(lx, 342, "verifier re-exploits every finding first.", 18, p["muted"], 400))

    x = lx
    for label in ("Self-hosted", "Bring your own LLM", "Apache-2.0"):
        svg, w = pill(x, 374, label, p)
        o.append(svg)
        x += w + 8

    cmd = "curl -sSL https://www.xalgorix.com/install | bash"
    cw = 20 + measure("$ " + cmd, 14, 400, True) + 20
    o.append(f'<rect x="{lx}" y="434" width="{cw:.1f}" height="48" rx="16" fill="{p["card"]}"/>')
    o.append(
        f'<text x="{lx + 20}" y="463" font-family="Geist Mono" font-size="14" fill="{p["muted"]}">'
        f'<tspan fill="{p["red_text"]}">{T("$")}</tspan> {esc(T(cmd))}</text>'
    )
    o.append(text(lx, 528, "Go + TypeScript · Ollama or any OpenAI-compatible model", 14, p["faint"], 400))

    # ---- right: live scan panel
    px, py, pw, ph = 624, 48, 528, 504
    o.append(f'<rect x="{px}" y="{py}" width="{pw}" height="{ph}" rx="24" fill="{p["card"]}"/>')
    ix = px + 24
    rx_ = px + pw - 24
    o.append(text(ix, py + 40, "xalgorix · live scan", 13, p["faint"], 400, mono=True))
    live, lw = pill(rx_ - 74, py + 22, "Live", p, size=13, h=28, fill=p["red_tint"], fg=p["red_tint_fg"], padx=12)
    o.append(live.replace(f'<circle', '<circle class="pulse"', 0))
    o.append(f'<circle class="pulse" cx="{rx_ - 74 + 12 + 4}" cy="{py + 36}" r="4" fill="{p["red_tint_fg"]}"/>')
    # re-layout the label to make room for the dot
    o[-2] = (
        f'<rect x="{rx_ - 74}" y="{py + 22}" width="74" height="28" rx="14" fill="{p["red_tint"]}"/>'
        + text(rx_ - 74 + 26, py + 22 + 14 + 13 * 0.36, "Live", 13, p["red_tint_fg"], 500)
    )
    CSS.append("@keyframes pulse{0%,100%{opacity:1}50%{opacity:.35}}.pulse{animation:pulse 1.8s ease-in-out infinite}")

    o.append(
        f'<text x="{ix}" y="{py + 84}" font-family="Geist Mono" font-size="15" fill="{p["text"]}">'
        f'<tspan fill="{p["red_text"]}">{T("$")}</tspan> {esc(T("xalgorix --target https://app.example.com"))}</text>'
    )

    # progress
    o.append(text(ix, py + 124, "Scan in progress", 13, p["muted"], 500))
    stops = [(0, 18, "8%"), (18, 34, "31%"), (34, 50, "52%"), (50, 64, "71%"), (64, 82, "88%"), (82, 100, "100%")]
    for i, (a, b, lab) in enumerate(stops):
        name = f"pct{i}-{theme}"
        visible_during(name, [(a, b)], final=(i == len(stops) - 1))
        o.append(text(rx_, py + 124, lab, 13, p["text"], 500, anchor="end", cls=name))
    tw = rx_ - ix
    o.append(f'<rect x="{ix}" y="{py + 136}" width="{tw}" height="8" rx="4" fill="{p["inset"]}"/>')
    CSS.append(
        "@keyframes fill{0%{transform:scaleX(.08)}18%{transform:scaleX(.31)}34%{transform:scaleX(.52)}"
        "50%{transform:scaleX(.71)}64%{transform:scaleX(.88)}82%,100%{transform:scaleX(1)}}"
        f".bar{{transform-box:fill-box;transform-origin:left center;animation:fill {LOOP}s linear infinite}}"
    )
    o.append(f'<rect class="bar" x="{ix}" y="{py + 136}" width="{tw}" height="8" rx="4" fill="{p["red"]}"/>')

    # phases
    phases = ["Reconnaissance", "Injection testing", "IDOR / BOLA", "SSRF testing", "Exploit verification"]
    spans = [(0, 18), (18, 34), (34, 50), (50, 64), (64, 82)]
    y0 = py + 170
    for i, (label, (a, b)) in enumerate(zip(phases, spans)):
        cy = y0 + i * 40 + 20
        if i:
            o.append(f'<rect x="{ix + 30}" y="{y0 + i * 40}" width="{tw - 30}" height="1" fill="{p["line"]}"/>')
        q, r, d = f"q{i}-{theme}", f"r{i}-{theme}", f"d{i}-{theme}"
        visible_during(q, [(0, a)] if a > 0 else [], final=False)
        visible_during(r, [(a, b)], final=False)
        visible_during(d, [(b, 100)], final=True)
        # queued
        o.append(f'<g class="{q}"><circle cx="{ix + 9}" cy="{cy}" r="7" fill="none" stroke="{p["faint"]}" stroke-opacity=".6" stroke-width="1.5"/>'
                 + text(rx_, cy + 4.5, "Queued", 13, p["faint"], 500, anchor="end") + "</g>")
        # running
        o.append(f'<g class="{r}"><circle class="pulse" cx="{ix + 9}" cy="{cy}" r="7" fill="{p["red"]}"/>'
                 + text(rx_, cy + 4.5, "Running", 13, p["red_text"], 500, anchor="end") + "</g>")
        # done
        o.append(f'<g class="{d}">' + check_icon(ix + 9, cy, 8, p["green_tint"], p["green"])
                 + text(rx_, cy + 4.5, "Done", 13, p["green"], 500, anchor="end") + "</g>")
        o.append(text(ix + 30, cy + 5, label, 15, p["text"], 400))

    # finding card
    fy = y0 + 5 * 40 + 14
    fh = py + ph - 24 - fy
    show = f"find-{theme}"
    visible_during(show, [(36, 100)], final=True)
    o.append(f'<g class="{show}">')
    o.append(f'<rect x="{ix}" y="{fy}" width="{tw}" height="{fh}" rx="16" fill="{p["inset"]}"/>')
    sev, sw = pill(ix + 16, fy + 14, "Critical · CVSS 9.1", p, size=12, h=24, fill=p["red_tint"], fg=p["red_tint_fg"], padx=10)
    o.append(sev)
    o.append(text(ix + 16 + sw + 12, fy + 31, "Phase 04", 12, p["faint"], 400, mono=True))
    o.append(text(ix + 16, fy + 62, "SQL injection in GET /api/orders?id=", 16, p["text"], 600, tracking=-0.01))
    vf, vd = f"vf-{theme}", f"vd-{theme}"
    visible_during(vf, [(36, 80)], final=False)
    visible_during(vd, [(80, 100)], final=True)
    o.append(f'<g class="{vf}">' + text(ix + 16, fy + 88, "Verifier re-exploiting…", 13, p["faint"], 500) + "</g>")
    o.append(f'<g class="{vd}">' + check_icon(ix + 23, fy + 83.5, 7, p["green_tint"], p["green"])
             + text(ix + 38, fy + 88, "Exploit-verified · curl proof and fix attached", 13, p["green"], 500) + "</g>")
    o.append("</g>")

    body = "".join(o)
    return W, H, body, theme


def wrap_svg(W, H, body, uid, label, animated=True, extra_css=""):
    css = "".join(CSS) if animated else ""
    reduce = "@media (prefers-reduced-motion:reduce){*{animation:none!important}}" if animated else ""
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" role="img" aria-label="{esc(label)}">'
        f"<defs>{grain_defs(PAL[uid], uid) if uid in PAL else ''}<style>FONTS{css}{reduce}{extra_css}</style></defs>"
        f"{body}</svg>"
    )


def divider():
    # neutral hairline with a matte red dot; reads on GitHub light and dark
    W, H = 1200, 48
    body = (
        '<rect x="120" y="23.25" width="460" height="1.5" rx=".75" fill="#8F8B84" fill-opacity=".45"/>'
        '<rect x="620" y="23.25" width="460" height="1.5" rx=".75" fill="#8F8B84" fill-opacity=".45"/>'
        '<circle class="pulse" cx="600" cy="24" r="5" fill="#B5383E"/>'
    )
    css = "@keyframes pulse{0%,100%{opacity:1}50%{opacity:.45}}.pulse{animation:pulse 3s ease-in-out infinite}@media (prefers-reduced-motion:reduce){.pulse{animation:none}}"
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" fill="none" role="img" aria-label="Section divider">'
        f"<style>{css}</style>{body}</svg>"
    )


def social():
    p = PAL["dark"]
    W, H = 1280, 640
    o = [f'<rect width="{W}" height="{H}" fill="{p["bg"]}"/>', f'<rect width="{W}" height="{H}" filter="url(#grain-dark)"/>']
    x = 88
    o.append(mark(x, 80, 64, p["red"]))
    o.append(text(x + 80, 124, "Xalgorix", 34, p["text"], 600, tracking=-0.02))
    o.append(text(x, 262, "The open-source AI pentester", 64, p["text"], 600, tracking=-0.035))
    o.append(text(x, 336, "that proves every finding.", 64, p["muted"], 600, tracking=-0.035))
    o.append(text(x, 396, "22-phase methodology · independent verifier · self-hosted, bring your own LLM", 22, p["muted"], 400))
    cx = x
    steps = ["Detect", "Exploit", "Verify", "Report"]
    for i, s in enumerate(steps):
        hot = s == "Verify"
        svg, w = pill(cx, 444, s, p, size=22, h=52, padx=24,
                      fill=p["red"] if hot else p["card"], fg=p["on_red"] if hot else p["text"], wght=500)
        o.append(svg)
        cx += w
        if i < len(steps) - 1:
            ax = cx + 14
            o.append(f'<path d="M{ax} 462 l8 8 l-8 8" fill="none" stroke="{p["faint"]}" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/>')
            cx += 36
    o.append(text(x, 564, "github.com/xalgorix/xalgorix", 22, p["faint"], 400, mono=True))
    lic, lw = pill(0, 0, "Apache-2.0", p, size=18, h=40, fill=p["card"], fg=p["muted"], padx=18)
    o.append(f'<g transform="translate({W - 88 - lw:.1f} 538)">{lic}</g>')
    return W, H, "".join(o)


def banner():
    p = PAL["dark"]
    W, H = 1086, 362  # rendered at 2x -> 2172x724
    o = [f'<rect width="{W}" height="{H}" fill="{p["bg"]}"/>', f'<rect width="{W}" height="{H}" filter="url(#grain-dark)"/>']
    x = 56
    o.append(mark(x, 52, 44, p["red"]))
    o.append(text(x + 56, 83, "Xalgorix", 24, p["text"], 600, tracking=-0.02))
    o.append(text(x, 164, "Most scanners detect.", 40, p["muted"], 600, tracking=-0.035))
    o.append(text(x, 210, "Xalgorix proves.", 40, p["text"], 600, tracking=-0.035))
    o.append(text(x, 250, "Open-source AI pentester. Every finding re-exploited first.", 15, p["muted"], 400))
    cx = x
    for label in ("Self-hosted", "Bring your own LLM", "Apache-2.0"):
        svg, w = pill(cx, 272, label, p, size=12, h=28, padx=12, fill=p["card"])
        o.append(svg)
        cx += w + 6
    # compact scan card, finished state
    px, py, pw, ph = 632, 40, 398, 282
    o.append(f'<rect x="{px}" y="{py}" width="{pw}" height="{ph}" rx="20" fill="{p["card"]}"/>')
    ix, rx_ = px + 20, px + pw - 20
    o.append(text(ix, py + 32, "Scan complete", 12, p["muted"], 500))
    o.append(text(rx_, py + 32, "100%", 12, p["text"], 500, anchor="end"))
    o.append(f'<rect x="{ix}" y="{py + 42}" width="{rx_ - ix}" height="6" rx="3" fill="{p["red"]}"/>')
    for i, label in enumerate(["Reconnaissance", "Injection testing", "Exploit verification"]):
        cy = py + 76 + i * 30
        if i:
            o.append(f'<rect x="{ix + 24}" y="{cy - 15}" width="{rx_ - ix - 24}" height="1" fill="{p["line"]}"/>')
        o.append(check_icon(ix + 7, cy, 7, p["green_tint"], p["green"]))
        o.append(text(ix + 24, cy + 4.5, label, 13, p["text"], 400))
        o.append(text(rx_, cy + 4, "Done", 11.5, p["green"], 500, anchor="end"))
    fy = py + 166
    o.append(f'<rect x="{ix}" y="{fy}" width="{rx_ - ix}" height="96" rx="14" fill="{p["inset"]}"/>')
    sev, sw = pill(ix + 14, fy + 14, "Critical · CVSS 9.1", p, size=11, h=22, fill=p["red_tint"], fg=p["red_tint_fg"], padx=9)
    o.append(sev)
    o.append(text(ix + 14, fy + 58, "SQL injection in GET /api/orders?id=", 14, p["text"], 600, tracking=-0.01))
    o.append(check_icon(ix + 20, fy + 77, 6, p["green_tint"], p["green"]))
    o.append(text(ix + 32, fy + 81, "Exploit-verified · proof attached", 12, p["green"], 500))
    return W, H, "".join(o)


# ----------------------------------------------------------------- build ---
outputs = {}
for theme in ("dark", "light"):
    W, H, body, uid = hero(theme)
    outputs[f"hero-{theme}.svg"] = wrap_svg(
        W, H, body, uid,
        "Xalgorix, the open-source AI pentester that proves vulnerabilities: a live scan works through "
        "its phases while an independent verifier re-exploits each finding and marks it exploit-verified.",
    )
CSS.clear()
W, H, body = social()
outputs["social-preview.svg"] = wrap_svg(W, H, body, "dark", "Xalgorix social preview", animated=False)
W, H, body = banner()
outputs["banner.svg"] = wrap_svg(W, H, body, "dark", "Xalgorix banner", animated=False)

faces = font_face(SANS, "Geist", USED_TEXT) + font_face(MONO, "Geist Mono", USED_TEXT)
for name, svg in outputs.items():
    (OUT_DIR / name).write_text(svg.replace("FONTS", faces))
(OUT_DIR / "divider.svg").write_text(divider())
for f in sorted(OUT_DIR.glob("*.svg")):
    print(f.name, f.stat().st_size)
