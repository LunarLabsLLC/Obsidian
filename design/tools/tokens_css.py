import json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "..", "tokens", "tokens.json")
OUT = os.path.join(HERE, "..", "tokens", "tokens.css")
DEFAULT_THEME, LIGHT_THEME, CONTRAST_THEME = "obsidian", "snow", "high-contrast"
DEFAULT_DENSITY = "comfortable"
ROOT_FONT_PX = 16

def resolve(tokens, value):
    while isinstance(value, str) and value.startswith("{") and value.endswith("}"):
        node = tokens
        for part in value[1:-1].split("."):
            node = node[part]
        value = node["$value"]
    return value

def leaves(node, path=()):
    if "$value" in node:
        yield path, node["$value"]
        return
    for key, child in node.items():
        if not key.startswith("$") and isinstance(child, dict):
            yield from leaves(child, path + (key,))

def dim(v):
    return f"{v['value']:g}{v['unit']}"

def rem(px):
    return f"{px / ROOT_FONT_PX:g}rem"

def family(names):
    return ", ".join(f'"{n}"' if " " in n else n for n in names)

def color(v):
    if v.get("alpha", 1) == 1:
        return v["hex"]
    r, g, b = (round(c * 255) for c in v["components"])
    return f"rgb({r} {g} {b} / {v['alpha']:g})"

def shadow(v):
    if v["color"].get("alpha", 1) == 0:
        return "none"
    return " ".join([dim(v["offsetX"]), dim(v["offsetY"]), dim(v["blur"]), dim(v["spread"]), color(v["color"])])

def block(selector, decls, indent=""):
    body = "".join(f"{indent}  {name}: {value};\n" for name, value in decls)
    return f"{indent}{selector} {{\n{body}{indent}}}\n"

def base_decls(tokens):
    p = tokens["primitive"]
    decls = [(f"--space-{k}", dim(v)) for (k,), v in leaves(p["space"])]
    decls += [(f"--radius-{k}", dim(v)) for (k,), v in leaves(p["radius"])]
    decls += [(f"--font-family-{k}", family(v)) for (k,), v in leaves(p["font"]["family"])]
    decls += [(f"--font-weight-{k}", str(v)) for (k,), v in leaves(p["font"]["weight"])]
    decls += [(f"--duration-{k}", dim(v)) for (k,), v in leaves(p["duration"])]
    decls += [(f"--easing-{k}", "cubic-bezier(" + ", ".join(f"{n:g}" for n in v) + ")") for (k,), v in leaves(p["easing"])]
    for (name,), v in leaves(tokens["typography"]):
        slot = v["fontFamily"][1:-1].rsplit(".", 1)[1]
        decls.append((f"--type-{name}", f"{v['fontWeight']} {rem(v['fontSize']['value'])}/{v['lineHeight']:g} var(--font-family-{slot})"))
        decls.append((f"--type-{name}-tracking", dim(v["letterSpacing"])))
    decls.append(("--touch-target-min", dim(tokens["density"]["touch-target-min"]["$value"])))
    return decls

def density_decls(tokens, name):
    return [(f"--density-{k}", dim(v)) for (k,), v in leaves(tokens["density"][name])]

def theme_decls(tokens, name):
    theme = tokens["theme"][name]
    decls = [("color-scheme", theme["$extensions"]["gg.scala.obsidian"]["polarity"])]
    decls += [("--color-" + "-".join(path), color(resolve(tokens, v))) for path, v in leaves(theme["color"])]
    decls += [(f"--shadow-{k}", shadow(v)) for (k,), v in leaves(theme["shadow"])]
    return decls

def build(tokens):
    parts = [block(":root", base_decls(tokens))]
    densities = [k for k, v in tokens["density"].items() if not k.startswith("$") and "$value" not in v]
    densities.sort(key=lambda k: k != DEFAULT_DENSITY)
    for name in densities:
        selector = f'[data-density="{name}"]'
        parts.append(block(f":root, {selector}" if name == DEFAULT_DENSITY else selector, density_decls(tokens, name)))
    themes = sorted((k for k in tokens["theme"] if not k.startswith("$")), key=lambda k: k != DEFAULT_THEME)
    for name in themes:
        selector = f'[data-theme="{name}"]'
        parts.append(block(f":root, {selector}" if name == DEFAULT_THEME else selector, theme_decls(tokens, name)))
    for query, name in (("prefers-color-scheme: light", LIGHT_THEME), ("prefers-contrast: more", CONTRAST_THEME)):
        parts.append(f"@media ({query}) {{\n" + block(":root:not([data-theme])", theme_decls(tokens, name), "  ") + "}\n")
    return "\n".join(parts)

def main():
    with open(SRC, encoding="utf-8") as f:
        css = build(json.load(f))
    if "--check" in sys.argv:
        with open(OUT, encoding="utf-8") as f:
            if f.read() != css:
                sys.exit("tokens.css is stale: run design/tools/tokens_css.py")
        print("tokens.css matches tokens.json")
        return
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(css)
    print(f"wrote {os.path.relpath(OUT)}: {css.count('--')} declarations")

if __name__ == "__main__":
    main()
