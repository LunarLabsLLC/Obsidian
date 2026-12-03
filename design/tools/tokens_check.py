import itertools, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from colorlib import accent_fit, contrast, delta_e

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
floors = ext["separation"]["floors"]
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
    accent = hexof(t, "accent.default")
    near = {mode or "normal": min((round(delta_e(accent, hexof(t, f"status.{s}.solid"), mode), 3), s) for s in st) for mode in (None, "protan", "deutan", "tritan")}
    report[t]["accentSeparation"] = near
    held = {"status pairs": sep["normal"][0] >= floors["statusPairs"]["normal"],
            "status pairs, simulated": all(sep[m][0] >= floors["statusPairs"]["cvd"] for m in ("protan", "deutan", "tritan")),
            "accent to status solid": near["normal"][0] >= floors["accentToStatusSolid"]}
    report[t]["separationPass"] = held
    fails += sum(1 for ok in held.values() if not ok)

look = ext["appearance"]
polarity = {t: doc["theme"][t]["$extensions"]["gg.scala.obsidian"]["polarity"] for t in themes}
for side in ("light", "dark"):
    if polarity.get(look["defaults"][side]) != side:
        fails += 1; print("FAIL appearance default", side, look["defaults"][side])
print("appearance: light", [t for t in themes if polarity[t] == "light"], "dark", [t for t in themes if polarity[t] == "dark"])

rules = ext["customAccent"]
accents = {}
for t in themes:
    if t in rules["excludedThemes"]:
        continue
    keys = {k for g in rules["guards"] for k in g.get("bg", []) if not k.startswith("accent.")} | {"text.on-accent", "text.primary", "accent.default"}
    resolved = {k: hexof(t, k) for k in keys}
    resolved.update(polarity=polarity[t], solids={s: hexof(t, f"status.{s}.solid") for s in ("success", "warning", "danger", "info")})
    own = accent_fit(resolved["accent.default"], resolved, rules)
    if own["outcome"] != "used":
        fails += 1; print("FAIL custom accent rule refuses the theme's own accent:", t, own)
    accents[t] = {pick: accent_fit(pick, resolved, rules) for pick in rules["samples"]}
    for pick, fit in accents[t].items():
        if fit["outcome"] != "refused" and accent_fit(fit["accent"][0], resolved, rules)["outcome"] != "used":
            fails += 1; print("FAIL custom accent result does not pass its own guards:", t, pick, fit)
report["customAccentSamples"] = accents

total = sum(len(r["rows"]) for r in report.values() if "rows" in r)
checks = sum(r2["n"] for r in report.values() for r2 in r.get("rows", []))
print(f"contrast: {total} pair groups, {checks} individual checks, failures: {fails}")
for t, r in report.items():
    if "rows" not in r:
        continue
    print(f"\n== {t} ({r['level']})")
    for row in r["rows"]:
        flag = "ok " if row["pass"] else "FAIL"
        print(f"  {flag} {row['id']:28s} {row['fg']} min {row['min']:5.2f} (need {row['need']}) worst on {row['worstBg']} {row['worstBgHex']}  n={row['n']}")
    print("  exempt (reported only):", r["exempt"])
    print("  status fg:", r["statusHex"])
    print("  status min deltaE-OK:", r["statusSeparation"])
    print("  accent to nearest status solid:", r["accentSeparation"])
    for name, ok in r["separationPass"].items():
        if not ok: print("  FAIL separation:", name)
print("\ncustom accent samples (u used, a adjusted with lightness shift, r refused):")
print(" " * 12, *rules["samples"])
for t, fits in accents.items():
    print(f"{t:12s}", *(f"{'u' if f['outcome'] == 'used' else 'r:' + f['failed'][0][0] if f['outcome'] == 'refused' else 'a%+.2f' % f['shift']:7s}" for f in fits.values()))
json.dump(report, open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tokens", "contrast-report.json"), "w"), indent=1)
sys.exit(1 if (fails or errors or dangling or not same) else 0)
