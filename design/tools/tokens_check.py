import itertools, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from colorlib import contrast, delta_e

path, schema_path = sys.argv[1], sys.argv[2]
doc = json.load(open(path))
schema = json.load(open(schema_path))

from jsonschema import Draft7Validator
errors = sorted(Draft7Validator(schema).iter_errors(doc), key=lambda e: list(e.absolute_path))
print("schema errors:", len(errors))
for e in errors[:10]:
    print("  ", "/".join(map(str, e.absolute_path)), "->", e.message[:160])

def walk(node, pre=()):
    for k, v in node.items():
        if k.startswith("$") or not isinstance(v, dict):
            continue
        if "$value" in v:
            yield pre + (k,), v
        else:
            yield from walk(v, pre + (k,))

tokens = {".".join(p): t for p, t in walk(doc)}
def resolve(name, seen=()):
    v = tokens[name]["$value"]
    if isinstance(v, str) and v.startswith("{") and v.endswith("}"):
        target = v[1:-1]
        assert target in tokens, f"dangling alias {name} -> {target}"
        assert target not in seen, f"alias cycle at {name}"
        return resolve(target, seen + (name,))
    return v

dangling = 0
for name, t in tokens.items():
    v = t["$value"]
    stack = [v]
    while stack:
        x = stack.pop()
        if isinstance(x, dict): stack.extend(x.values())
        elif isinstance(x, list): stack.extend(x)
        elif isinstance(x, str) and x.startswith("{") and x.endswith("}"):
            if x[1:-1] not in tokens:
                dangling += 1; print("dangling", name, x)
print("tokens:", len(tokens), "dangling aliases:", dangling)

ext = doc["$extensions"]["gg.scala.obsidian"]
cfg = ext["contrast"]
themes = list(doc["theme"].keys())
keysets = {t: sorted(k[len(f"theme.{t}."):] for k in tokens if k.startswith(f"theme.{t}.")) for t in themes}
same = all(keysets[t] == keysets[themes[0]] for t in themes)
print("themes:", themes, "identical semantic key sets:", same, "keys per theme:", len(keysets[themes[0]]))

def hexof(theme, key):
    return resolve(f"theme.{theme}.color.{key}")["hex"]

fails = 0
report = {}
for t in themes:
    level = cfg["themeLevel"][t]
    th = cfg["thresholds"][level]
    rows = []
    for p in cfg["pairs"]:
        need = th[p["kind"]]
        vals = [(contrast(hexof(t, p["fg"]), hexof(t, bg)), bg) for bg in p["bg"]]
        worst, worst_bg = min(vals)
        ok = worst >= need
        fails += 0 if ok else 1
        rows.append({"id": p["id"], "fg": hexof(t, p["fg"]), "need": need, "min": round(worst, 2), "worstBg": worst_bg, "worstBgHex": hexof(t, worst_bg), "max": round(max(vals)[0], 2), "n": len(vals), "pass": ok})
    report[t] = {"level": level, "rows": rows}
    exempt = {k: round(min(contrast(hexof(t, k), hexof(t, bg)) for bg in ("bg.canvas", "bg.surface", "bg.raised")), 2) for k in cfg["exempt"]}
    report[t]["exempt"] = exempt
    st = {s: hexof(t, f"status.{s}.fg") for s in ("success", "warning", "danger", "info")}
    sep = {}
    for mode in (None, "protan", "deutan", "tritan"):
        d = {f"{a}/{b}": delta_e(st[a], st[b], mode) for a, b in itertools.combinations(st, 2)}
        k = min(d, key=d.get)
        sep[mode or "normal"] = (round(d[k], 3), k)
    report[t]["statusSeparation"] = sep
    report[t]["statusHex"] = st

total = sum(len(r["rows"]) for r in report.values())
checks = sum(r2["n"] for r in report.values() for r2 in r["rows"])
print(f"contrast: {total} pair groups, {checks} individual checks, failures: {fails}")
for t, r in report.items():
    print(f"\n== {t} ({r['level']})")
    for row in r["rows"]:
        flag = "ok " if row["pass"] else "FAIL"
        print(f"  {flag} {row['id']:28s} {row['fg']} min {row['min']:5.2f} (need {row['need']}) worst on {row['worstBg']} {row['worstBgHex']}  n={row['n']}")
    print("  exempt (reported only):", r["exempt"])
    print("  status fg:", r["statusHex"])
    print("  status min deltaE-OK:", r["statusSeparation"])
json.dump(report, open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tokens", "contrast-report.json"), "w"), indent=1)
sys.exit(1 if (fails or errors or dangling or not same) else 0)
