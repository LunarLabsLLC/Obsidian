import json, os, shutil, struct, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
BRAND = os.path.join(HERE, "..", "..", "assets", "brand")
OUT = os.path.join(BRAND, "platform")
APPLE = os.path.join(HERE, "..", "..", "apple", "Obsidian", "Resources", "Assets.xcassets")
APP_ID = "gg.scala.obsidian"
SMALL, ROUNDED, FULL = "favicon.svg", "app-icon-rounded.svg", "app-icon.svg"
UNLOCKED = ("toolbar-unlocked.svg", "toolbar-unlocked-rounded.svg")
ICNS = [("icp4", 16), ("icp5", 32), ("ic07", 128), ("ic08", 256), ("ic09", 512), ("ic10", 1024), ("ic11", 32), ("ic12", 64), ("ic13", 256), ("ic14", 512)]
ICO = [16, 20, 24, 32, 40, 48, 64, 128, 256]
HICOLOR = [16, 22, 24, 32, 48, 64, 128, 256, 512]
EXTENSION = [16, 19, 32, 38, 48, 128]
IOS_APPEARANCES = {"light": "app-icon-ios.svg", "dark": "app-icon-ios-dark.svg", "tinted": "app-icon-ios-tinted.svg"}
MAC_POINTS = [16, 32, 128, 256, 512]
DENSITIES = {"mdpi": 1, "hdpi": 1.5, "xhdpi": 2, "xxhdpi": 3, "xxxhdpi": 4}
ADAPTIVE = """<?xml version="1.0" encoding="utf-8"?>
<adaptive-icon xmlns:android="http://schemas.android.com/apk/res/android">
    <background android:drawable="@mipmap/ic_launcher_background"/>
    <foreground android:drawable="@mipmap/ic_launcher_foreground"/>
    <monochrome android:drawable="@mipmap/ic_launcher_monochrome"/>
</adaptive-icon>
"""

def out(*parts):
    path = os.path.join(OUT, *parts)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    return path

def render(source, size, target, opaque=False):
    subprocess.run(["rsvg-convert", "-w", str(size), "-h", str(size), os.path.join(BRAND, source), "-o", target], check=True)
    if opaque:
        subprocess.run(["magick", target, "-background", "#0A0B0D", "-alpha", "remove", "-alpha", "off", target], check=True)
    return target

def tile(size, small=SMALL, rounded=ROUNDED):
    return small if size <= 48 else rounded

def mac_tile(size):
    return "app-icon-macos-small.svg" if size <= 64 else "app-icon-macos.svg"

def write_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
        f.write("\n")

def macos():
    entries = []
    for kind, size in ICNS:
        with open(render(mac_tile(size), size, out("macos", "Obsidian.iconset", f"{kind}-{size}.png")), "rb") as f:
            data = f.read()
        entries.append(kind.encode() + struct.pack(">I", len(data) + 8) + data)
    body = b"".join(entries)
    with open(out("macos", "Obsidian.icns"), "wb") as f:
        f.write(b"icns" + struct.pack(">I", len(body) + 8) + body)
    shutil.rmtree(os.path.join(OUT, "macos", "Obsidian.iconset"))

def windows():
    frames = [render(tile(size), size, out("windows", f"frame-{size}.png")) for size in ICO]
    subprocess.run(["magick", *frames, out("windows", "obsidian.ico")], check=True)
    for frame in frames:
        os.remove(frame)

def apple():
    info = {"author": "xcode", "version": 1}
    icon = os.path.join(APPLE, "AppIcon.appiconset")
    shutil.rmtree(icon, ignore_errors=True)
    os.makedirs(icon)
    images = []
    for look, source in IOS_APPEARANCES.items():
        name = f"ios-{look}.png"
        render(source, 1024, os.path.join(icon, name), opaque=look == "light")
        images.append({"filename": name, "idiom": "universal", "platform": "ios", "size": "1024x1024"})
        if look != "light":
            images[-1]["appearances"] = [{"appearance": "luminosity", "value": look}]
    tinted = os.path.join(icon, "ios-tinted.png")
    subprocess.run(["magick", tinted, "-colorspace", "Gray", tinted], check=True)
    for points in MAC_POINTS:
        for scale in (1, 2):
            name = f"mac-{points * scale}.png"
            render(mac_tile(points * scale), points * scale, os.path.join(icon, name))
            images.append({"filename": name, "idiom": "mac", "scale": f"{scale}x", "size": f"{points}x{points}"})
    subprocess.run(["magick", "mogrify", "-strip", "-define", "png:exclude-chunks=date,time", os.path.join(icon, "*.png")], check=True)
    write_json(os.path.join(icon, "Contents.json"), {"images": images, "info": info})
    write_json(os.path.join(APPLE, "Contents.json"), {"info": info})

def android():
    with open(out("android", "res", "mipmap-anydpi-v26", "ic_launcher.xml"), "w", encoding="utf-8") as f:
        f.write(ADAPTIVE)
    for density, scale in DENSITIES.items():
        for layer in ("background", "foreground", "monochrome"):
            render(f"android-adaptive-{layer}.svg", round(108 * scale), out("android", "res", f"mipmap-{density}", f"ic_launcher_{layer}.png"))
        render(ROUNDED, round(48 * scale), out("android", "res", f"mipmap-{density}", "ic_launcher.png"))

def linux():
    for size in HICOLOR:
        render(tile(size), size, out("linux", "hicolor", f"{size}x{size}", "apps", f"{APP_ID}.png"))
    shutil.copyfile(os.path.join(BRAND, ROUNDED), out("linux", "hicolor", "scalable", "apps", f"{APP_ID}.svg"))

def web():
    icons = []
    for purpose, source in (("any", ROUNDED), ("maskable", FULL)):
        for size in (192, 512):
            name = f"icon-{size}.png" if purpose == "any" else f"icon-maskable-{size}.png"
            render(source, size, out("web", name), opaque=purpose == "maskable")
            icons.append({"src": name, "sizes": f"{size}x{size}", "type": "image/png", "purpose": purpose})
    render("app-icon-ios.svg", 180, out("web", "apple-touch-icon.png"), opaque=True)
    write_json(out("web", "manifest-icons.json"), {"icons": icons})

def extension():
    for size in EXTENSION:
        render(tile(size), size, out("extension", f"locked-{size}.png"))
        render(tile(size, *UNLOCKED), size, out("extension", f"unlocked-{size}.png"))

if __name__ == "__main__":
    for tool in ("rsvg-convert", "magick"):
        if not shutil.which(tool):
            sys.exit(f"{tool} is required")
    for build in (macos, windows, apple, android, linux, web, extension):
        if sys.argv[1:] and build.__name__ not in sys.argv[1:]:
            continue
        build()
        print("built", build.__name__)
