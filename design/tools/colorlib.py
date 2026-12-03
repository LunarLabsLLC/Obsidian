import math

def hex_to_rgb(h):
    h = h.lstrip("#")
    return tuple(int(h[i:i+2], 16)/255 for i in (0, 2, 4))

def rgb_to_hex(rgb):
    return "#" + "".join(f"{max(0, min(255, round(c*255))):02X}" for c in rgb)

def lin(c):
    return c/12.92 if c <= 0.04045 else ((c + 0.055)/1.055)**2.4

def delin(c):
    return 12.92*c if c <= 0.0031308 else 1.055*(c**(1/2.4)) - 0.055

def luminance(h):
    r, g, b = (lin(c) for c in hex_to_rgb(h))
    return 0.2126*r + 0.7152*g + 0.0722*b

def contrast(a, b):
    la, lb = luminance(a), luminance(b)
    hi, lo = max(la, lb), min(la, lb)
    return (hi + 0.05)/(lo + 0.05)

def oklab_to_linear(L, a, b):
    l_ = L + 0.3963377774*a + 0.2158037573*b
    m_ = L - 0.1055613458*a - 0.0638541728*b
    s_ = L - 0.0894841775*a - 1.2914855480*b
    l, m, s = l_**3, m_**3, s_**3
    return (4.0767416621*l - 3.3077115913*m + 0.2309699292*s,
            -1.2684380046*l + 2.6097574011*m - 0.3413193965*s,
            -0.0041960863*l - 0.7034186147*m + 1.7076147010*s)

def linear_to_oklab(r, g, b):
    l = 0.4122214708*r + 0.5363325363*g + 0.0514459929*b
    m = 0.2119034982*r + 0.6806995451*g + 0.1073969566*b
    s = 0.0883024619*r + 0.2817188376*g + 0.6299787005*b
    l_, m_, s_ = (math.copysign(abs(v)**(1/3), v) for v in (l, m, s))
    return (0.2104542553*l_ + 0.7936177850*m_ - 0.0040720468*s_,
            1.9779984951*l_ - 2.4285922050*m_ + 0.4505937099*s_,
            0.0259040371*l_ + 0.7827717662*m_ - 0.8086757660*s_)

def oklch_hex(L, C, h):
    hr = math.radians(h)
    c = C
    for _ in range(60):
        rgb = oklab_to_linear(L, c*math.cos(hr), c*math.sin(hr))
        if all(-0.0005 <= v <= 1.0005 for v in rgb):
            break
        c *= 0.97
    return rgb_to_hex(tuple(delin(max(0.0, min(1.0, v))) for v in rgb))

CVD = {
    "protan": ((0.152286, 1.052583, -0.204868), (0.114503, 0.786281, 0.099216), (-0.003882, -0.048116, 1.051998)),
    "deutan": ((0.367322, 0.860646, -0.227968), (0.280085, 0.672501, 0.047413), (-0.011820, 0.042940, 0.968881)),
    "tritan": ((1.255528, -0.076749, -0.178779), (-0.078411, 0.930809, 0.147602), (0.004733, 0.691367, 0.303900)),
}

def oklab_of(h, cvd=None):
    rgb = [lin(c) for c in hex_to_rgb(h)]
    if cvd:
        m = CVD[cvd]
        rgb = [max(0.0, min(1.0, sum(m[i][j]*rgb[j] for j in range(3)))) for i in range(3)]
    return linear_to_oklab(*rgb)

def delta_e(a, b, cvd=None):
    x, y = oklab_of(a, cvd), oklab_of(b, cvd)
    return math.sqrt(sum((p - q)**2 for p, q in zip(x, y)))

def oklch_of(h):
    L, a, b = oklab_of(h)
    return L, math.hypot(a, b), math.degrees(math.atan2(b, a)) % 360

def accent_fit(pick, theme, rules):
    L0, C, hue = oklch_of(pick)
    low, high = rules["search"]["range"]
    hover, pressed = rules["derives"]["accent.hover"], rules["derives"]["accent.pressed"]
    def at(L):
        trio = [oklch_hex(max(0.0, min(1.0, L + d["lightness"])), C*d["chroma"], hue) for d in ({"lightness": 0, "chroma": 1}, hover, pressed)]
        label = max((theme["text.on-accent"], theme["text.primary"]), key=lambda c: contrast(c, trio[0]))
        failed = []
        for g in rules["guards"]:
            if "minDeltaE" in g:
                near = min(theme["solids"], key=lambda s: delta_e(trio[0], theme["solids"][s]))
                if delta_e(trio[0], theme["solids"][near]) < g["minDeltaE"]: failed.append((g["id"], near))
            else:
                fgs = trio[:1] if g["fg"] != "text.on-accent" else [label]
                bgs = trio if g["fg"] == "text.on-accent" else [theme[k] for k in g["bg"]]
                if min(contrast(f, b) for f in fgs for b in bgs) < g["min"]: failed.append((g["id"], None))
        return trio, label, failed
    first = at(L0)
    if not first[2]:
        return {"outcome": "used", "accent": first[0], "label": first[1], "shift": 0.0}
    toward = 1 if theme["polarity"] == "dark" else -1
    for k in range(1, round(rules["search"]["maxShift"]/rules["search"]["step"]) + 1):
        for sign in (toward, -toward):
            L = L0 + sign*k*rules["search"]["step"]
            if low <= L <= high:
                trio, label, failed = at(L)
                if not failed:
                    return {"outcome": "adjusted", "accent": trio, "label": label, "shift": round(L - L0, 2)}
    return {"outcome": "refused", "failed": first[2]}
