#!/bin/sh
set -eu

python3 - "$1" <<'PYTHON'
import json
import pathlib
import re
import sys

folder = pathlib.Path(sys.argv[1])
manifest = json.loads((folder / "manifest.json").read_text())
wanted = re.compile(r"^(\d\d[a-z]?-[a-z-]+)-(light|dark)_")
kept = set()


def walk(node):
    if isinstance(node, dict):
        name = node.get("suggestedHumanReadableName")
        exported = node.get("exportedFileName")
        if name and exported:
            match = wanted.match(name)
            if match:
                target = folder / f"{match.group(1)}.png"
                (folder / exported).replace(target)
                kept.add(target)
        for value in node.values():
            walk(value)
    elif isinstance(node, list):
        for value in node:
            walk(value)


walk(manifest)
for path in folder.iterdir():
    if path not in kept:
        path.unlink()
print(f"{len(kept)} screenshots in {folder}")
PYTHON
