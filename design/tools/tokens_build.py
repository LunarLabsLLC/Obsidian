import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from colorlib import hex_to_rgb, oklch_hex

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tokens", "tokens.json")
EXT = "gg.scala.obsidian"

def C(h, alpha=None):
    v = {"colorSpace": "srgb", "components": [round(c, 4) for c in hex_to_rgb(h)], "hex": h.upper()}
    if alpha is not None:
        v["alpha"] = alpha
    return v

def color(h, desc=None):
    t = {"$value": C(h)}
    if desc: t["$description"] = desc
    return t

def ref(path, desc=None):
    t = {"$value": "{" + path + "}"}
    if desc: t["$description"] = desc
    return t

def px(v): return {"value": v, "unit": "px"}
def ms(v): return {"value": v, "unit": "ms"}

NEUTRAL = {"0": "#FFFFFF", "25": "#F7F8F9", "50": "#EFF0F2", "100": "#E3E5E8", "200": "#D2D5DA", "300": "#AEB2B9",
           "400": "#959AA2", "450": "#7A7E86", "500": "#5F636B", "600": "#4D5159", "700": "#33363D", "750": "#292C32",
           "800": "#212328", "850": "#1B1D21", "900": "#141518", "950": "#0D0E10", "975": "#060607", "1000": "#000000"}
BONE = {"50": "#FFFFFF", "100": "#F6F5F2", "200": "#EDECE8", "300": "#D6D4CD", "400": "#B9B6AE"}
STEPS = {"100": (.96, .03), "200": (.88, .07), "300": (.80, .13), "400": (.70, .16), "500": (.60, .17),
         "600": (.50, .15), "700": (.42, .12), "800": (.30, .07), "900": (.22, .04)}
HUES = {"green": 152, "amber": 78, "red": 27, "blue": 255, "orange": 52, "teal": 195, "violet": 295, "pink": 350}
LIFT = {"green": 0.0, "amber": 0.04, "red": -0.07, "blue": -0.02, "orange": -0.02, "teal": 0.02, "violet": -0.04, "pink": -0.05}
LIFTED = ("200", "300", "400", "500", "600", "700")
STATUS = ("success", "warning", "danger", "info")
STATUS_HUE = {"success": "green", "warning": "amber", "danger": "red", "info": "blue"}
CATEGORY = ("red", "orange", "amber", "green", "teal", "blue", "violet", "pink")
TINT_L = {"0": 1.0, "10": .988, "25": .979, "50": .955, "100": .921, "200": .872, "300": .763, "400": .685, "450": .592, "500": .499,
          "600": .434, "650": .385, "700": .333, "750": .293, "800": .256, "850": .230, "900": .196, "950": .164, "975": .123, "1000": 0.0}
TINT = {"grey": (0, 0.0, 0.0), "sand": (85, .008, .007), "slate": (245, .006, .024), "navy": (266, .014, .042),
        "mauve": (300, .008, .020), "pine": (160, .010, .024), "blush": (18, .006, .018)}
MUTED = {"denim": (258, {"200": (.87, .060), "300": (.80, .085), "400": (.73, .090)}),
         "ice": (220, {"200": (.89, .045), "300": (.82, .060), "400": (.75, .065)}),
         "sage": (145, {"200": (.89, .050), "300": (.83, .065), "400": (.76, .070)}),
         "lilac": (308, {"500": (.52, .100), "600": (.45, .105), "700": (.38, .100)}),
         "rose": (0, {"500": (.565, .100), "600": (.52, .110), "700": (.45, .090)})}

def tint(L, hue, c_light, c_dark):
    return oklch_hex(L, c_light + (c_dark - c_light)*min(1.0, max(0.0, (.9 - L)/.5)), hue)

primitive_color = {"$type": "color",
                   "neutral": {k: color(v) for k, v in NEUTRAL.items()},
                   "bone": {k: color(v) for k, v in BONE.items()}}
for name, hue in HUES.items():
    primitive_color[name] = {k: color(oklch_hex(L + (LIFT[name] if k in LIFTED else 0.0), Ch, hue)) for k, (L, Ch) in STEPS.items()}
for name, (hue, c_light, c_dark) in TINT.items():
    primitive_color[name] = {k: color(tint(L, hue, c_light, c_dark)) for k, L in TINT_L.items()}
for name, (hue, steps) in MUTED.items():
    primitive_color[name] = {k: color(oklch_hex(L, Ch, hue)) for k, (L, Ch) in steps.items()}

def n(k): return f"primitive.color.neutral.{k}"
def b(k): return f"primitive.color.bone.{k}"
def h(name, k): return f"primitive.color.{name}.{k}"
def fam(name): return lambda k: h(name, k)

def theme(desc, polarity, target, bg, text, border, accent, st_fg, st_bg, st_border, st_solid, cat_fg, cat_bg, neutral_status, shadows):
    status = {}
    for s in STATUS:
        hue = STATUS_HUE[s]
        solid, on_solid = st_solid(hue)
        status[s] = {"fg": ref(h(hue, st_fg)), "bg": ref(st_bg(hue)), "border": ref(h(hue, st_border)),
                     "solid": ref(solid), "on-solid": ref(on_solid)}
    status["neutral"] = {k: ref(v) for k, v in neutral_status.items()}
    return {"$description": desc,
            "$extensions": {EXT: {"polarity": polarity, "status": "verified", "contrastTarget": target}},
            "color": {"$type": "color",
                      "bg": {k: ref(v) for k, v in bg.items()},
                      "text": {k: ref(v) for k, v in text.items()},
                      "border": {k: ref(v) for k, v in border.items()},
                      "accent": {k: ref(v) for k, v in accent.items()},
                      "status": status,
                      "category": {c: {"fg": ref(h(c, cat_fg)), "bg": ref(cat_bg(c))} for c in CATEGORY}},
            "shadow": {"$type": "shadow", **shadows}}

def shadow(hexcol, alpha, y, blur):
    return {"$value": {"color": C(hexcol, alpha), "offsetX": px(0), "offsetY": px(y), "blur": px(blur), "spread": px(0)}}

def dark_solid(hue):
    return (h(hue, "400"), n("950"))

def light_solid(hue):
    return (h(hue, "700" if hue == "amber" else "600"), n("0"))

obsidian = theme(
    "Signature dark theme. Cool charcoal surfaces, bone text and bone primary actions. Hue appears only where it carries meaning.",
    "dark", "WCAG 2.2 AA",
    bg={"canvas": n("950"), "surface": n("900"), "raised": n("850"), "overlay": n("800"), "inset": n("975"), "hover": n("850"), "selected": n("750")},
    text={"primary": b("200"), "secondary": n("300"), "tertiary": n("400"), "disabled": n("500"), "on-accent": n("950"), "link": h("blue", "300")},
    border={"subtle": n("800"), "default": n("700"), "strong": n("450"), "focus": h("blue", "300"), "selected": b("200")},
    accent={"default": b("200"), "hover": b("50"), "pressed": b("300")},
    st_fg="300", st_bg=lambda hue: h(hue, "900"), st_border="800", st_solid=dark_solid,
    cat_fg="300", cat_bg=lambda c: h(c, "900"),
    neutral_status={"fg": n("300"), "bg": n("850"), "border": n("700")},
    shadows={"raised": shadow("#000000", 0.0, 0, 0), "overlay": shadow("#000000", 0.5, 8, 24)})

snow = theme(
    "Default light theme. White surfaces on a cool off-white canvas, ink text and ink primary actions.",
    "light", "WCAG 2.2 AA",
    bg={"canvas": n("25"), "surface": n("0"), "raised": n("0"), "overlay": n("0"), "inset": n("50"), "hover": n("50"), "selected": n("100")},
    text={"primary": n("950"), "secondary": n("600"), "tertiary": n("500"), "disabled": n("300"), "on-accent": n("0"), "link": h("blue", "600")},
    border={"subtle": n("100"), "default": n("200"), "strong": n("450"), "focus": h("blue", "600"), "selected": n("950")},
    accent={"default": n("950"), "hover": n("850"), "pressed": n("1000")},
    st_fg="700", st_bg=lambda hue: h(hue, "100"), st_border="200", st_solid=light_solid,
    cat_fg="600", cat_bg=lambda c: h(c, "100"),
    neutral_status={"fg": n("600"), "bg": n("50"), "border": n("200")},
    shadows={"raised": shadow("#0D0E10", 0.06, 1, 2), "overlay": shadow("#0D0E10", 0.14, 8, 24)})

high_contrast = theme(
    "High contrast dark theme. Pure black surfaces separated by visible borders, white text, cyan focus indicator.",
    "dark", "WCAG 2.2 AAA for text, 4.5:1 for interface boundaries",
    bg={"canvas": n("1000"), "surface": n("1000"), "raised": n("950"), "overlay": n("950"), "inset": n("1000"), "hover": n("850"), "selected": n("700")},
    text={"primary": n("0"), "secondary": n("100"), "tertiary": n("200"), "disabled": n("400"), "on-accent": n("1000"), "link": h("blue", "200")},
    border={"subtle": n("400"), "default": n("300"), "strong": n("0"), "focus": h("teal", "200"), "selected": n("0")},
    accent={"default": n("0"), "hover": n("100"), "pressed": n("200")},
    st_fg="200", st_bg=lambda hue: n("1000"), st_border="200", st_solid=lambda hue: (h(hue, "200"), n("1000")),
    cat_fg="200", cat_bg=lambda c: h(c, "900"),
    neutral_status={"fg": n("100"), "bg": n("1000"), "border": n("300")},
    shadows={"raised": shadow("#000000", 0.0, 0, 0), "overlay": shadow("#000000", 0.0, 0, 0)})

BG = ("canvas", "surface", "raised", "overlay", "inset", "hover", "selected")
TEXT = ("primary", "secondary", "tertiary", "disabled")
EDGE = ("subtle", "default", "strong")
TRIO = ("default", "hover", "pressed")

def tinted(desc, polarity, f, bg, text, border, accent, on_accent, tone=None, lift=0.5, signal=None):
    g = lambda v: v if "." in v else f(v)
    dark = polarity == "dark"
    bg, text, border, accent = (dict(zip(keys, map(g, vals))) for keys, vals in ((BG, bg), (TEXT, text), (EDGE, border), (TRIO, accent)))
    signal = signal or h("blue", "300" if dark else "600")
    tone = tone or ("900" if dark else "100")
    return theme(desc, polarity, "WCAG 2.2 AA", bg=bg,
                 text={**text, "on-accent": g(on_accent), "link": signal},
                 border={**border, "focus": signal, "selected": accent["default"]},
                 accent=accent,
                 st_fg="300" if dark else "700", st_bg=lambda hue: h(hue, tone), st_border=str(int(tone) - 100) if dark else "200",
                 st_solid=dark_solid if dark else light_solid,
                 cat_fg="300" if dark else "600", cat_bg=lambda c: h(c, tone),
                 neutral_status={"fg": text["secondary"], "bg": bg["raised" if dark else "inset"], "border": border["default"]},
                 shadows={"raised": shadow("#000000", 0.0, 0, 0), "overlay": shadow("#000000", lift, 8, 24)} if dark else
                         {"raised": shadow("#0D0E10", 0.06, 1, 2), "overlay": shadow("#0D0E10", 0.14, 8, 24)})

BONE_TRIO = (b("200"), b("50"), b("300"))

midnight = tinted(
    "Deep navy dark theme. Blue-black surfaces with a muted blue for primary actions and selection.",
    "dark", fam("navy"), bg=("950", "900", "850", "800", "975", "850", "750"), text=("50", "300", "400", "500"),
    border=("800", "700", "450"), accent=(h("denim", "300"), h("denim", "200"), h("denim", "400")), on_accent="950")

ebony = tinted(
    "True black dark theme for OLED panels. Window and panes are pure black, separated by hairlines; bone primary actions.",
    "dark", fam("neutral"), bg=("1000", "1000", "950", "900", "950", "900", "800"), text=(b("200"), "300", "400", "500"),
    border=("800", "700", "450"), accent=BONE_TRIO, on_accent="950")

graphite = tinted(
    "Dim neutral dark theme with no hue in its greys and a narrower contrast range, for bright rooms.",
    "dark", fam("grey"), bg=("800", "750", "700", "700", "850", "700", "650"), text=("50", "200", "300", "450"),
    border=("650", "600", "400"), accent=(h("grey", "100"), h("grey", "0"), h("grey", "200")), on_accent="950", tone="800", lift=0.4)

carbon = tinted(
    "Warm dark grey, matte like cast iron, a step lighter than Obsidian. Bone primary actions.",
    "dark", fam("sand"), bg=("900", "850", "800", "750", "950", "800", "750"), text=(b("200"), "300", "400", "500"),
    border=("750", "650", "450"), accent=BONE_TRIO, on_accent="950")

glacier = tinted(
    "Dim blue-grey dark theme with an ice-blue accent. An original arctic palette; it is not the Nord palette.",
    "dark", fam("slate"), bg=("800", "750", "700", "700", "850", "700", "650"), text=("50", "200", "300", "450"),
    border=("650", "600", "400"), accent=(h("ice", "300"), h("ice", "200"), h("ice", "400")), on_accent="950", tone="800", lift=0.4)

forest = tinted(
    "Green-black dark theme with a pale sage accent kept well away from the success green.",
    "dark", fam("pine"), bg=("900", "850", "800", "750", "950", "800", "750"), text=("50", "300", "400", "500"),
    border=("750", "650", "450"), accent=(h("sage", "300"), h("sage", "200"), h("sage", "400")), on_accent="950")

ivory = tinted(
    "Warm off-white light theme. Paper canvas, no pure white, warm ink text and primary actions.",
    "light", fam("sand"), bg=("50", "10", "10", "10", "100", "50", "100"), text=("950", "600", "500", "300"),
    border=("100", "200", "450"), accent=("950", "850", "1000"), on_accent="10")

slate = tinted(
    "Muted blue-grey light theme with reduced glare. No surface is brighter than a pale grey; slate-blue primary actions.",
    "light", fam("slate"), bg=("100", "50", "25", "25", "200", "100", "200"), text=("950", "700", "600", "400"),
    border=("200", "300", "500"), accent=("700", "650", "800"), on_accent="10", signal=h("blue", "700"))

lavender = tinted(
    "Light theme with a soft violet for primary actions and selection on faintly tinted neutrals.",
    "light", fam("mauve"), bg=("25", "0", "0", "0", "50", "50", "100"), text=("950", "600", "500", "300"),
    border=("100", "200", "450"), accent=(h("lilac", "600"), h("lilac", "500"), h("lilac", "700")), on_accent="0")

rose = tinted(
    "Light theme with a restrained warm pink for primary actions and selection, lighter and cooler than the danger red.",
    "light", fam("blush"), bg=("25", "0", "0", "0", "50", "50", "100"), text=("950", "600", "500", "300"),
    border=("100", "200", "450"), accent=(h("rose", "600"), h("rose", "500"), h("rose", "700")), on_accent="0")

THEMES = {"obsidian": obsidian, "midnight": midnight, "ebony": ebony, "graphite": graphite, "carbon": carbon, "glacier": glacier, "forest": forest,
          "snow": snow, "ivory": ivory, "slate": slate, "lavender": lavender, "rose": rose, "high-contrast": high_contrast}

SANS = ["Inter", "system-ui", "-apple-system", "Segoe UI", "Roboto", "sans-serif"]
MONO = ["JetBrains Mono", "ui-monospace", "SFMono-Regular", "Menlo", "Consolas", "monospace"]

def typo(size, line, weight, tracking=0, family="sans"):
    return {"$value": {"fontFamily": "{primitive.font.family." + family + "}", "fontSize": px(size), "fontWeight": weight,
                       "letterSpacing": px(tracking), "lineHeight": round(line/size, 4)}}

surfaces = ["bg.canvas", "bg.surface", "bg.raised", "bg.overlay", "bg.inset", "bg.hover", "bg.selected"]
panes = ["bg.canvas", "bg.surface", "bg.raised", "bg.overlay"]
pairs = [
    {"id": "text-primary", "fg": "text.primary", "bg": surfaces, "kind": "text"},
    {"id": "text-secondary", "fg": "text.secondary", "bg": surfaces, "kind": "text"},
    {"id": "text-tertiary", "fg": "text.tertiary", "bg": surfaces, "kind": "text"},
    {"id": "text-link", "fg": "text.link", "bg": surfaces, "kind": "text"},
    {"id": "text-on-accent", "fg": "text.on-accent", "bg": ["accent.default", "accent.hover", "accent.pressed"], "kind": "text"},
    {"id": "accent-boundary", "fg": "accent.default", "bg": panes, "kind": "ui"},
    {"id": "border-strong", "fg": "border.strong", "bg": panes + ["bg.inset"], "kind": "ui"},
    {"id": "border-focus", "fg": "border.focus", "bg": surfaces, "kind": "ui"},
    {"id": "border-selected", "fg": "border.selected", "bg": ["bg.selected"], "kind": "ui"},
]
for s in STATUS:
    pairs.append({"id": f"status-{s}-fg", "fg": f"status.{s}.fg", "bg": panes + [f"status.{s}.bg"], "kind": "text"})
    pairs.append({"id": f"status-{s}-on-solid", "fg": f"status.{s}.on-solid", "bg": [f"status.{s}.solid"], "kind": "text"})
    pairs.append({"id": f"status-{s}-solid", "fg": f"status.{s}.solid", "bg": panes, "kind": "ui"})
pairs.append({"id": "text-primary-on-status-bg", "fg": "text.primary", "bg": [f"status.{s}.bg" for s in STATUS], "kind": "text"})
pairs.append({"id": "status-neutral-fg", "fg": "status.neutral.fg", "bg": panes + ["status.neutral.bg"], "kind": "text"})
for c in CATEGORY:
    pairs.append({"id": f"category-{c}", "fg": f"category.{c}.fg", "bg": [f"category.{c}.bg", "bg.surface"], "kind": "ui"})

doc = {
    "$schema": "https://www.designtokens.org/schemas/2025.10/format.json",
    "$description": "Obsidian design tokens. Draft 0.1.0, pending design sign-off. Primitive values feed semantic theme tokens; product code reads semantic tokens only.",
    "$extensions": {EXT: {
        "version": "0.2.0",
        "status": "draft",
        "verifiedThemes": list(THEMES),
        "renamed": {"nord": {"to": "glacier", "reason": "The Nord palette is MIT licensed, but its own status and comment colours fall below 4.5:1 on its backgrounds, so the theme is an original arctic palette and does not use the Nord name."}},
        "appearance": {
            "preferences": {"mode": ["system", "light", "dark", "schedule"], "light": "any theme with light polarity", "dark": "any theme with dark polarity",
                            "schedule": "two local clock times, lightFrom and darkFrom"},
            "defaults": {"mode": "system", "light": "snow", "dark": "obsidian", "schedule": {"lightFrom": "07:00", "darkFrom": "19:00"}},
            "resolution": ["Mode light resolves to the light preference and mode dark to the dark preference.",
                           "Mode system resolves to the light or dark preference from the operating system's colour scheme, and follows it when it changes.",
                           "Mode schedule resolves to the light preference from lightFrom until darkFrom on the device clock and to the dark preference otherwise. It uses no location and no network.",
                           "In system and schedule modes an operating-system request for more contrast resolves to high-contrast.",
                           "System is a mode, not a palette: it has no token values of its own."],
            "storage": "Read before unlock, so kept outside the vault on each device."},
        "customAccent": {
            "input": "One sRGB colour chosen by the user. It is resolved separately for every theme and never replaces the stored pick.",
            "derives": {"accent.default": "The pick. The guard may move its OKLCH lightness; hue and chroma are kept.",
                        "accent.hover": {"lightness": 0.05, "chroma": 0.9},
                        "accent.pressed": {"lightness": -0.07, "chroma": 1.0},
                        "text.on-accent": "The theme's text.on-accent or text.primary, whichever has the higher contrast on accent.default.",
                        "border.selected": "accent.default"},
            "fixed": ["bg", "text.primary", "text.secondary", "text.tertiary", "text.disabled", "text.link", "border.subtle", "border.default", "border.strong", "border.focus", "status", "category", "shadow"],
            "guards": [{"id": "boundary", "fg": "accent.default", "bg": panes, "min": 3.0},
                       {"id": "label", "fg": "text.on-accent", "bg": ["accent.default", "accent.hover", "accent.pressed"], "min": 4.5},
                       {"id": "selection", "fg": "border.selected", "bg": ["bg.selected"], "min": 3.0},
                       {"id": "status", "from": "accent.default", "to": "status.*.solid", "minDeltaE": 0.10}],
            "search": {"step": 0.01, "maxShift": 0.25, "range": [0.2, 0.95]},
            "outcomes": {"used": "Every guard passes with the pick as chosen.",
                         "adjusted": "Lightness is moved to the nearest value within maxShift that passes every guard: lighter first in dark themes, darker first in light themes. The interface shows the pick and the adjusted colour side by side.",
                         "refused": "No lightness within maxShift passes. The theme keeps its own accent and the interface names the guard that failed."},
            "excludedThemes": ["high-contrast"],
            "samples": ["#7C5CFF", "#0A84FF", "#E11D48", "#F5C400", "#2E7D32", "#1B1B1F", "#FFFFFF", "#8A8F98"]},
        "separation": {
            "method": "Euclidean distance in OKLab on resolved sRGB values. Colour-vision deficiency is simulated with the Machado et al. 2009 matrices at full severity.",
            "floors": {"statusPairs": {"normal": 0.09, "cvd": 0.025}, "accentToStatusSolid": 0.10},
            "basis": "The status-pair floors are the worst values measured on Obsidian, Snow and High Contrast, rounded down. They stop a theme from being worse than those three; they are not a perceptual guarantee."},
        "contrast": {
            "method": "WCAG 2.x relative luminance contrast ratio on resolved sRGB values",
            "thresholds": {"AA": {"text": 4.5, "ui": 3.0}, "AAA": {"text": 7.0, "ui": 4.5}},
            "themeLevel": {name: "AAA" if name == "high-contrast" else "AA" for name in THEMES},
            "exempt": ["text.disabled", "border.subtle", "border.default"],
            "pairs": pairs}}},
    "primitive": {
        "color": primitive_color,
        "space": {"$type": "dimension", **{str(v): {"$value": px(v)} for v in (0, 2, 4, 8, 12, 16, 20, 24, 32, 40, 48, 64)}},
        "radius": {"$type": "dimension", "none": {"$value": px(0)}, "xs": {"$value": px(2)}, "sm": {"$value": px(4)}, "md": {"$value": px(6)},
                   "lg": {"$value": px(8)}, "xl": {"$value": px(12)}, "full": {"$value": px(9999), "$description": "Avatars and switch tracks only."}},
        "font": {"family": {"$type": "fontFamily", "sans": {"$value": SANS}, "mono": {"$value": MONO}},
                 "weight": {"$type": "fontWeight", "regular": {"$value": 400}, "medium": {"$value": 500}, "semibold": {"$value": 600}}},
        "duration": {"$type": "duration", "instant": {"$value": ms(80)}, "fast": {"$value": ms(120)}, "base": {"$value": ms(180)}, "slow": {"$value": ms(260)}},
        "easing": {"$type": "cubicBezier", "standard": {"$value": [0.2, 0, 0, 1]}, "enter": {"$value": [0, 0, 0, 1]}, "exit": {"$value": [0.4, 0, 1, 1]}},
    },
    "typography": {"$type": "typography",
                   "caption": typo(11, 16, 500, 0.1), "label": typo(12, 16, 500), "body-sm": typo(13, 20, 400), "body": typo(14, 20, 400),
                   "body-lg": typo(16, 24, 400), "title-sm": typo(14, 20, 600), "title": typo(16, 24, 600), "heading": typo(20, 28, 600, -0.2),
                   "display": typo(28, 36, 600, -0.4), "secret": typo(14, 20, 400, 0, "mono"), "code": typo(13, 20, 400, 0, "mono")},
    "density": {"$type": "dimension",
                "compact": {"control-height": {"$value": px(28)}, "row-height": {"$value": px(36)}, "pane-padding": {"$value": px(12)}, "stack-gap": {"$value": px(8)}},
                "comfortable": {"control-height": {"$value": px(32)}, "row-height": {"$value": px(44)}, "pane-padding": {"$value": px(16)}, "stack-gap": {"$value": px(12)}},
                "spacious": {"control-height": {"$value": px(40)}, "row-height": {"$value": px(52)}, "pane-padding": {"$value": px(20)}, "stack-gap": {"$value": px(16)}},
                "touch-target-min": {"$value": px(44), "$description": "Minimum hit area on touch platforms regardless of density."}},
    "theme": THEMES,
}
os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, "w") as fh:
    json.dump(doc, fh, indent=2)
    fh.write("\n")
print("written", OUT, os.path.getsize(OUT))
