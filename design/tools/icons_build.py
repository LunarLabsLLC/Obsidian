import json, os, re, shutil, sys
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
    "chevron.left", "chevron.right",
    "action.reveal", "action.conceal", "action.copy", "action.add", "action.lock", "action.close",
    "action.settings", "status.info", "status.warning", "status.danger",
)
SET = "open"
MARKS = {"standard": "mark-mono.svg", "micro": "mark-micro.svg"}
SVG_NS = "{http://www.w3.org/2000/svg}"
GRID = 24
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


def swift_path(data):
    tokens = iter(re.findall(r"[A-Za-z]|[-+]?(?:\d*\.\d+|\d+\.?\d*)|[^\s,]", data))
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
            case "C":
                x1, y1, x2, y2, x, y = (float(value) for value in [token, *(next(tokens) for _ in range(5))])
                yield (f"path.addCurve(to: CGPoint(x: {x:.12g}, y: {y:.12g}), "
                       f"control1: CGPoint(x: {x1:.12g}, y: {y1:.12g}), "
                       f"control2: CGPoint(x: {x2:.12g}, y: {y2:.12g}))")
            case _:
                raise ValueError(f"unsupported Swift glyph path command: {command!r}")


def swift_glyph(name, glyph_nodes, stroke_width):
    paths = {}
    for tag, attrs in glyph_nodes:
        if tag == "path" and attrs.keys() <= {"d", "stroke-width"}:
            commands = swift_path(attrs["d"])
        elif tag == "rect" and attrs.keys() <= {"x", "y", "width", "height", "rx", "stroke-width"}:
            x, y, width, height, radius = (float(attrs[key]) for key in ("x", "y", "width", "height", "rx"))
            commands = [f"path.addRoundedRect(in: CGRect(x: {x:g}, y: {y:g}, width: {width:g}, height: {height:g}), "
                        f"cornerSize: CGSize(width: {radius:g}, height: {radius:g}), style: .circular)"]
        else:
            raise ValueError(f"{name}: unsupported Swift glyph node {tag} {attrs}")
        paths.setdefault(float(attrs.get("stroke-width", stroke_width)), []).extend(commands)
    return paths


def build_swift(icons, stroke_width):
    glyphs = {f"{group}.{role}": group + role.capitalize()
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
        if set_id == "free":
            write_output(SWIFT, build_swift(icons, manifest["sets"][set_id]["strokeWidth"]))


if __name__ == "__main__":
    main()
