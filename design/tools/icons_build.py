import json, os, shutil, sys
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
ICONS = os.path.join(HERE, "..", "icons")
MANIFEST = os.path.join(ICONS, "manifest.json")
BRAND = os.path.join(HERE, "..", "..", "assets", "brand")
SHARED = os.path.join(HERE, "..", "prototypes", "shared")
MODULE = os.path.join(ICONS, "iconsax-free.js")
MODULE_HEAD = "export default "
OUTPUTS = {"free": "icons.js", "open": "icons-open.js"}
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


def build(manifest, set_id):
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
    marks = {}
    for cut, filename in MARKS.items():
        root = ET.parse(os.path.join(BRAND, filename)).getroot()
        marks[cut] = {"viewBox": root.attrib["viewBox"], "d": root.find(SVG_NS + "path").attrib["d"]}
    return ("window.OBSIDIAN_ICON_SET = " + json.dumps({"id": set_id, **manifest["sets"][set_id]}, separators=(",", ":")) + ";\n"
            + "window.OBSIDIAN_ICONS = " + json.dumps(icons, separators=(",", ":")) + ";\n"
            + "window.OBSIDIAN_MARKS = " + json.dumps(marks, separators=(",", ":")) + ";\n")


def main():
    with open(MANIFEST, encoding="utf-8") as f:
        manifest = json.load(f)
    if "--vendor" in sys.argv:
        vendor(manifest, sys.argv[sys.argv.index("--vendor") + 1])
    if "--iconsax" in sys.argv:
        embed(manifest, sys.argv[sys.argv.index("--iconsax") + 1])
    for set_id, filename in OUTPUTS.items():
        out = os.path.join(SHARED, filename)
        js = build(manifest, set_id)
        if "--check" in sys.argv:
            with open(out, encoding="utf-8") as f:
                if f.read() != js:
                    sys.exit(f"{os.path.relpath(out)} is stale, run icons_build.py")
            print(f"{os.path.relpath(out)} is current")
            continue
        with open(out, "w", encoding="utf-8") as f:
            f.write(js)
        print(f"wrote {os.path.relpath(out)}: {len(manifest['icons'])} icons from the {set_id} set")


if __name__ == "__main__":
    main()
