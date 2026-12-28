import json, math, os, re, shutil, sys
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
ICONS = os.path.join(HERE, "..", "icons")
MANIFEST = os.path.join(ICONS, "manifest.json")
BRAND = os.path.join(HERE, "..", "..", "assets", "brand")
SHARED = os.path.join(HERE, "..", "prototypes", "shared")
MODULE = os.path.join(ICONS, "iconsax-free.js")
MODULE_HEAD = "export default "
OUTPUTS = {"free": "icons.js", "open": "icons-open.js"}
SWIFT = os.path.join(HERE, "..", "..", "apple", "Obsidian", "Design", "IconGlyph.generated.swift")
APPLE_ICONS = (
    "chevron.left", "chevron.right", "chevron.down",
    "action.reveal", "action.conceal", "action.copy", "action.add", "action.lock", "action.close",
    "action.settings", "action.edit", "action.search", "action.sort", "action.filter", "action.open", "action.confirm",
    "action.restore", "action.generate", "action.regenerate", "theme.system", "theme.light", "theme.dark", "key.enter", "state.biometric", "state.synced", "nav.all-items", "nav.backup", "nav.vault", "vault.home",
    "vault.work", "vault.family", "vault.servers", "vault.travel",
    "status.info", "status.warning", "status.danger", "field.email", "field.password", "field.username", "item.api-credential", "item.card", "item.certificate",
    "item.crypto-phrase", "item.custom", "item.database", "item.document", "item.env",
    "item.identity", "item.licence", "item.note", "item.passkey", "item.recovery-codes",
    "item.server", "item.ssh-key", "item.wifi",
)
SET = "open"
MARKS = {"standard": "mark-mono.svg", "micro": "mark-micro.svg"}
SVG_NS = "{http://www.w3.org/2000/svg}"
GRID = 24
SWIFT_STROKE = 1.75
SVG_STROKE = {"stroke-width": "1", "stroke-linecap": "butt", "stroke-linejoin": "miter"}
RENDERED_STROKE = {"stroke-width": "1.5", "stroke-linecap": "round", "stroke-linejoin": "round"}


def glyph_path(set_dir, glyph):
    return os.path.join(ICONS, glyph + ".svg") if "/" in glyph else os.path.join(ICONS, set_dir, glyph + ".svg")


def nodes(path):
    return [[el.tag.replace(SVG_NS, ""), dict(el.attrib)] for el in ET.parse(path).getroot() if el.tag != SVG_NS + "title"]


def shapes(parent):
    for el in parent:
        tag = el.tag.replace(SVG_NS, "")
        if tag == "g":
            yield from shapes(el)
        elif tag != "defs":
            yield tag, dict(el.attrib)


def painted(attrs, shift):
    out = {key: value for key, value in attrs.items() if key not in ("fill", "stroke", "stroke-miterlimit")}
    if attrs.get("fill", "none") != "none":
        out["fill"] = "currentColor"
    if "stroke" in attrs:
        out = {**SVG_STROKE, **out}
        if out["stroke-linejoin"] == "miter" and "stroke-miterlimit" in attrs:
            out["stroke-miterlimit"] = attrs["stroke-miterlimit"]
        out = {key: value for key, value in out.items() if RENDERED_STROKE.get(key) != value}
    else:
        out["stroke"] = "none"
    return {**out, **shift}


def iconsax_nodes(path):
    root = ET.parse(path).getroot()
    left, top, width, height = (float(part) for part in root.attrib["viewBox"].split())
    dx, dy = (GRID - width) / 2 - left, (GRID - height) / 2 - top
    shift = {"transform": f"translate({dx:g} {dy:g})"} if dx or dy else {}
    return [[tag, painted(attrs, shift)] for tag, attrs in shapes(root)]


def vendor(manifest, source):
    target = os.path.join(ICONS, manifest["sets"][SET]["path"])
    os.makedirs(target, exist_ok=True)
    glyphs = sorted({entry[SET] for entry in manifest["icons"].values() if "/" not in entry[SET]})
    for glyph in glyphs:
        shutil.copyfile(os.path.join(source, "icons", glyph + ".svg"), os.path.join(target, glyph + ".svg"))
    shutil.copyfile(os.path.join(source, "LICENSE"), os.path.join(target, "LICENSE"))
    print(f"vendored {len(glyphs)} glyphs and LICENSE from {source}")


def embed(manifest, source):
    held = {name: {"glyph": entry["free"], "nodes": iconsax_nodes(os.path.join(source, entry["free"] + ".svg"))}
            for name, entry in sorted(manifest["icons"].items()) if "/" not in entry["free"]}
    module = {"notice": manifest["sets"]["free"]["notice"], "icons": held}
    with open(MODULE, "w", encoding="utf-8") as f:
        f.write(MODULE_HEAD + json.dumps(module, separators=(",", ":")) + ";\n")
    print(f"embedded {len(held)} icons from {source} in {os.path.relpath(MODULE)}")


def embedded():
    with open(MODULE, encoding="utf-8") as f:
        return json.loads(f.read()[len(MODULE_HEAD):].rstrip().rstrip(";"))


def resolve_icons(manifest, set_id):
    set_dir = manifest["sets"][SET]["path"]
    module = embedded() if set_id == "free" else {"icons": {}}
    icons, missing = {}, []
    for name, entry in sorted(manifest["icons"].items()):
        glyph = entry.get(set_id, "")
        held = module["icons"].get(name)
        if set_id == "free" and "/" not in glyph:
            if held and held["glyph"] == glyph:
                icons[name] = held["nodes"]
            else:
                missing.append(name)
        elif os.path.isfile(glyph_path(set_dir, glyph)) and not held:
            icons[name] = nodes(glyph_path(set_dir, glyph))
        else:
            missing.append(name)
    missing += sorted(set(module["icons"]) - set(manifest["icons"]))
    if missing:
        sys.exit(f"{set_id}: glyph and manifest disagree for: " + ", ".join(missing))
    return icons


def build(manifest, set_id, icons):
    marks = {}
    for cut, filename in MARKS.items():
        root = ET.parse(os.path.join(BRAND, filename)).getroot()
        marks[cut] = {"viewBox": root.attrib["viewBox"], "d": root.find(SVG_NS + "path").attrib["d"]}
    return ("window.OBSIDIAN_ICON_SET = " + json.dumps({"id": set_id, **manifest["sets"][set_id]}, separators=(",", ":")) + ";\n"
            + "window.OBSIDIAN_ICONS = " + json.dumps(icons, separators=(",", ":")) + ";\n"
            + "window.OBSIDIAN_MARKS = " + json.dumps(marks, separators=(",", ":")) + ";\n")


def swift_curve(x1, y1, x2, y2, x, y):
    return (f"path.addCurve(to: CGPoint(x: {x:.6g}, y: {y:.6g}), "
            f"control1: CGPoint(x: {x1:.6g}, y: {y1:.6g}), "
            f"control2: CGPoint(x: {x2:.6g}, y: {y2:.6g}))")


def arc_curves(x1, y1, rx, ry, turn, large, sweep, x2, y2):
    cos_t, sin_t = math.cos(math.radians(turn)), math.sin(math.radians(turn))
    half_x, half_y = (x1 - x2) / 2, (y1 - y2) / 2
    px, py = cos_t * half_x + sin_t * half_y, cos_t * half_y - sin_t * half_x
    if not (px or py):
        return
    grow = max(1, math.hypot(px / rx, py / ry))
    rx, ry = rx * grow, ry * grow
    spread = (rx * py) ** 2 + (ry * px) ** 2
    scale = math.sqrt(max(0, (rx * ry) ** 2 / spread - 1)) * (-1 if large == sweep else 1)
    cx, cy = scale * rx * py / ry, -scale * ry * px / rx
    begin = math.atan2((py - cy) / ry, (px - cx) / rx)
    span = math.atan2((-py - cy) / ry, (-px - cx) / rx) - begin
    span += 2 * math.pi * ((sweep and span < 0) - (not sweep and span > 0))
    count = math.ceil(abs(span) / (math.pi / 2) - 1e-9)
    step = span / count
    pull = 4 / 3 * math.tan(step / 4)

    def place(u, v):
        u, v = rx * u + cx, ry * v + cy
        return cos_t * u - sin_t * v + (x1 + x2) / 2, sin_t * u + cos_t * v + (y1 + y2) / 2

    for index in range(count):
        a, b = begin + index * step, begin + (index + 1) * step
        yield (*place(math.cos(a) - pull * math.sin(a), math.sin(a) + pull * math.cos(a)),
               *place(math.cos(b) + pull * math.sin(b), math.sin(b) - pull * math.cos(b)),
               *place(math.cos(b), math.sin(b)))


def swift_path(data):
    tokens = iter(re.findall(r"[A-Za-z]|[-+]?(?:\d*\.\d+|\d+\.?\d*)|[^\s,]", split_flags(data)))
    command = None
    x, y = start_x, start_y = 0, 0
    for token in tokens:
        if token.isalpha():
            command = token
            if command in ("Z", "z"):
                yield "path.closeSubpath()"
                x, y = start_x, start_y
                command = None
                continue
            token = next(tokens)
        match command:
            case "M" | "m" | "L" | "l":
                next_x, next_y = float(token), float(next(tokens))
                if command.islower():
                    next_x, next_y = x + next_x, y + next_y
                method = "move" if command in ("M", "m") else "addLine"
                yield f"path.{method}(to: CGPoint(x: {next_x:.12g}, y: {next_y:.12g}))"
                x, y = next_x, next_y
                if command in ("M", "m"):
                    start_x, start_y = x, y
                    command = "l" if command == "m" else "L"
            case "H" | "h" | "V" | "v":
                if command in ("H", "h"):
                    x = (x if command == "h" else 0) + float(token)
                else:
                    y = (y if command == "v" else 0) + float(token)
                yield f"path.addLine(to: CGPoint(x: {x:.12g}, y: {y:.12g}))"
            case "C" | "c":
                values = [float(value) for value in [token, *(next(tokens) for _ in range(5))]]
                if command == "c":
                    values = [value + (y if index % 2 else x) for index, value in enumerate(values)]
                yield swift_curve(*values)
                x, y = values[4:]
            case "A" | "a":
                rx, ry, turn, large, sweep, end_x, end_y = (float(value) for value in [token, *(next(tokens) for _ in range(6))])
                if command == "a":
                    end_x, end_y = x + end_x, y + end_y
                yield from (swift_curve(*curve) for curve in arc_curves(x, y, rx, ry, turn, large, sweep, end_x, end_y))
                x, y = end_x, end_y
            case _:
                raise ValueError(f"unsupported Swift glyph path command: {command!r}")


def split_flags(data):
    number = r"[-+]?(?:\d*\.\d+|\d+)"
    gap = r"[\s,]*"
    arc = re.compile(f"({number}){gap}({number}){gap}({number}){gap}([01]){gap}([01]){gap}({number}){gap}({number})")
    return re.sub(r"([Aa])([^A-Za-z]*)", lambda part: part[1] + arc.sub(r"\1 \2 \3 \4 \5 \6 \7 ", part[2]), data)


def swift_glyph(name, glyph_nodes, stroke_width):
    paths = {}
    for tag, attrs in glyph_nodes:
        if tag == "path" and attrs.keys() <= {"d", "stroke-width"}:
            commands = swift_path(attrs["d"])
        elif tag == "circle" and attrs.keys() <= {"cx", "cy", "r", "fill"}:
            x, y, radius = (float(attrs[key]) for key in ("cx", "cy", "r"))
            commands = [f"path.addEllipse(in: CGRect(x: {x - radius:g}, y: {y - radius:g}, "
                        f"width: {2 * radius:g}, height: {2 * radius:g}))"]
        elif tag == "ellipse" and attrs.keys() <= {"cx", "cy", "rx", "ry"}:
            x, y, rx, ry = (float(attrs[key]) for key in ("cx", "cy", "rx", "ry"))
            commands = [f"path.addEllipse(in: CGRect(x: {x - rx:g}, y: {y - ry:g}, width: {2 * rx:g}, height: {2 * ry:g}))"]
        elif tag == "line" and attrs.keys() <= {"x1", "x2", "y1", "y2"}:
            commands = swift_path("M{x1} {y1}L{x2} {y2}".format(**attrs))
        elif tag == "rect" and attrs.keys() <= {"x", "y", "width", "height", "rx", "ry", "stroke-width"}:
            x, y, width, height, radius = (float(attrs[key]) for key in ("x", "y", "width", "height", "rx"))
            commands = [f"path.addRoundedRect(in: CGRect(x: {x:g}, y: {y:g}, width: {width:g}, height: {height:g}), "
                        f"cornerSize: CGSize(width: {radius:g}, height: {radius:g}), style: .circular)"]
        else:
            raise ValueError(f"{name}: unsupported Swift glyph node {tag} {attrs}")
        paths.setdefault(float(attrs.get("stroke-width", stroke_width)), []).extend(commands)
    return paths


def build_swift(icons, stroke_width):
    glyphs = {f"{group}.{role}": group + "".join(part.capitalize() for part in role.split("-"))
              for group, role in (name.split(".") for name in APPLE_ICONS)}
    lines = ["import SwiftUI", "", "enum IconGlyph: String {"]
    lines.extend(f'    case {case} = "{name}"' for name, case in glyphs.items())
    lines.extend(["", f"    static let grid: CGFloat = {GRID}", "", "    var outline: Path {", "        switch self {"])
    for name, case in glyphs.items():
        lines.extend([f"        case .{case}:", "            return Path { outline in"])
        for width, commands in swift_glyph(name, icons[name], stroke_width).items():
            lines.append(f"                outline.addPath(Self.stroke(width: {width:g}) {{ path in")
            lines.extend(f"                    {command}" for command in commands)
            lines.append("                })")
        lines.append("            }")
    lines.extend([
        "        }",
        "    }",
        "",
        "    private static func stroke(width: CGFloat, draw: (inout Path) -> Void) -> Path {",
        "        var path = Path()",
        "        draw(&path)",
        "        return path.strokedPath(StrokeStyle(lineWidth: width, lineCap: .round, lineJoin: .round))",
        "    }",
        "}",
        "",
    ])
    return "\n".join(lines)


def write_output(path, content):
    if "--check" in sys.argv:
        try:
            with open(path, encoding="utf-8") as f:
                current = f.read()
        except FileNotFoundError:
            current = None
        if current != content:
            sys.exit(f"{os.path.relpath(path)} is stale, run icons_build.py")
        print(f"{os.path.relpath(path)} is current")
        return
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
    print(f"wrote {os.path.relpath(path)}")


def main():
    with open(MANIFEST, encoding="utf-8") as f:
        manifest = json.load(f)
    if "--vendor" in sys.argv:
        vendor(manifest, sys.argv[sys.argv.index("--vendor") + 1])
    if "--iconsax" in sys.argv:
        embed(manifest, sys.argv[sys.argv.index("--iconsax") + 1])
    for set_id, filename in OUTPUTS.items():
        icons = resolve_icons(manifest, set_id)
        write_output(os.path.join(SHARED, filename), build(manifest, set_id, icons))
        if set_id == SET:
            write_output(SWIFT, build_swift(icons, SWIFT_STROKE))


if __name__ == "__main__":
    main()
