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

primitive_color = {"$type": "color",
                   "neutral": {k: color(v) for k, v in NEUTRAL.items()},
                   "bone": {k: color(v) for k, v in BONE.items()}}
for name, hue in HUES.items():
    primitive_color[name] = {k: color(oklch_hex(L + (LIFT[name] if k in LIFTED else 0.0), Ch, hue)) for k, (L, Ch) in STEPS.items()}

def n(k): return f"primitive.color.neutral.{k}"
def b(k): return f"primitive.color.bone.{k}"
def h(name, k): return f"primitive.color.{name}.{k}"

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

planned = [
    {"name": "System", "polarity": "follows OS", "intent": "Not a palette. Resolves to Obsidian when the OS is dark and Snow when it is light; both sides are user-configurable."},
    {"name": "Midnight", "polarity": "dark", "intent": "Blue-black surfaces with a blue accent."},
    {"name": "Ebony", "polarity": "dark", "intent": "True black canvas for OLED panels, bone accent."},
    {"name": "Graphite", "polarity": "dark", "intent": "Mid-grey dark with lower overall contrast range for bright rooms."},
    {"name": "Carbon", "polarity": "dark", "intent": "Warm neutral dark, bone accent."},
    {"name": "Ivory", "polarity": "light", "intent": "Warm paper-white light theme, ink accent."},
    {"name": "Slate", "polarity": "light", "intent": "Cool grey light theme with reduced glare."},
    {"name": "Lavender", "polarity": "light", "intent": "Light theme with a violet accent."},
    {"name": "Nord", "polarity": "dark", "intent": "Built on the Nord palette; licence and attribution to confirm before shipping."},
    {"name": "Forest", "polarity": "dark", "intent": "Green-tinted dark with a green accent; success status must stay distinguishable from the accent."},
    {"name": "Rose", "polarity": "light", "intent": "Light theme with a rose accent; danger status must stay distinguishable from the accent."},
]

doc = {
    "$schema": "https://www.designtokens.org/schemas/2025.10/format.json",
    "$description": "Obsidian design tokens. Draft 0.1.0, pending design sign-off. Primitive values feed semantic theme tokens; product code reads semantic tokens only.",
    "$extensions": {EXT: {
        "version": "0.1.0",
        "status": "draft",
        "verifiedThemes": ["obsidian", "snow", "high-contrast"],
        "plannedThemes": planned,
        "contrast": {
            "method": "WCAG 2.x relative luminance contrast ratio on resolved sRGB values",
            "thresholds": {"AA": {"text": 4.5, "ui": 3.0}, "AAA": {"text": 7.0, "ui": 4.5}},
            "themeLevel": {"obsidian": "AA", "snow": "AA", "high-contrast": "AAA"},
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
    "theme": {"obsidian": obsidian, "snow": snow, "high-contrast": high_contrast},
}
os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, "w") as fh:
    json.dump(doc, fh, indent=2)
    fh.write("\n")
print("written", OUT, os.path.getsize(OUT))
