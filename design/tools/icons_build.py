import json, os, shutil, sys
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.abspath(__file__))
ICONS = os.path.join(HERE, "..", "icons")
MANIFEST = os.path.join(ICONS, "manifest.json")
BRAND = os.path.join(HERE, "..", "..", "assets", "brand")
OUT = os.path.join(HERE, "..", "prototypes", "shared", "icons.js")
SET = "open"
MARKS = {"standard": "mark-mono.svg", "micro": "mark-micro.svg"}
SVG_NS = "{http://www.w3.org/2000/svg}"

def glyph_path(set_dir, glyph):
    return os.path.join(ICONS, glyph + ".svg") if "/" in glyph else os.path.join(ICONS, set_dir, glyph + ".svg")

def nodes(path):
    return [[el.tag.replace(SVG_NS, ""), dict(el.attrib)] for el in ET.parse(path).getroot() if el.tag != SVG_NS + "title"]

def vendor(manifest, source):
    target = os.path.join(ICONS, manifest["sets"][SET]["path"])
    os.makedirs(target, exist_ok=True)
    glyphs = sorted({entry[SET] for entry in manifest["icons"].values() if "/" not in entry[SET]})
    for glyph in glyphs:
        shutil.copyfile(os.path.join(source, "icons", glyph + ".svg"), os.path.join(target, glyph + ".svg"))
    shutil.copyfile(os.path.join(source, "LICENSE"), os.path.join(target, "LICENSE"))
    print(f"vendored {len(glyphs)} glyphs and LICENSE from {source}")

def build(manifest):
    set_dir = manifest["sets"][SET]["path"]
    missing = [name for name, entry in manifest["icons"].items() if not os.path.isfile(glyph_path(set_dir, entry.get(SET, "")))]
    if missing:
        sys.exit("no glyph file for: " + ", ".join(missing))
    icons = {name: nodes(glyph_path(set_dir, entry[SET])) for name, entry in sorted(manifest["icons"].items())}
    marks = {}
    for cut, filename in MARKS.items():
        root = ET.parse(os.path.join(BRAND, filename)).getroot()
        marks[cut] = {"viewBox": root.attrib["viewBox"], "d": root.find(SVG_NS + "path").attrib["d"]}
    return ("window.OBSIDIAN_ICONS = " + json.dumps(icons, separators=(",", ":")) + ";\n"
            + "window.OBSIDIAN_MARKS = " + json.dumps(marks, separators=(",", ":")) + ";\n")

def main():
    with open(MANIFEST, encoding="utf-8") as f:
        manifest = json.load(f)
    if "--vendor" in sys.argv:
        vendor(manifest, sys.argv[sys.argv.index("--vendor") + 1])
    js = build(manifest)
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(js)
    print(f"wrote {os.path.relpath(OUT)}: {len(manifest['icons'])} icons")

if __name__ == "__main__":
    main()
