#!/usr/bin/env bash
set -euo pipefail

if [ "$(.lefthook/changed.sh rust)" = skip ]; then
  echo "no rust inputs changed relative to origin/main, skipped"
  exit 0
fi

CHANGED=$(git diff --no-renames --name-only "$(git merge-base origin/main HEAD)" HEAD)
export CHANGED
scopes=$(cargo metadata --locked --format-version 1 | python3 -I -c '
import json, os, sys
meta = json.load(sys.stdin)
root = meta["workspace_root"]
members = {p["id"]: p for p in meta["packages"] if p["id"] in meta["workspace_members"]}
dirs = {pid: os.path.relpath(os.path.dirname(p["manifest_path"]), root) for pid, p in members.items()}
affected = set()
for path in os.environ["CHANGED"].splitlines():
    owners = [pid for pid, d in dirs.items() if d != "." and path.startswith(d + "/")]
    if not owners or not (path.endswith(".rs") or path.endswith("/Cargo.toml")):
        print("--workspace\n--workspace")
        sys.exit()
    affected.add(max(owners, key=lambda pid: len(dirs[pid])))
users = {}
for node in meta["resolve"]["nodes"]:
    for dep in node["deps"]:
        users.setdefault(dep["pkg"], set()).add(node["id"])
todo = list(affected)
while todo:
    for user in users.get(todo.pop(), ()):
        if user in members and user not in affected:
            affected.add(user)
            todo.append(user)
def flags(ids):
    return " ".join("-p " + members[pid]["name"] for pid in sorted(ids)) or "--doc-none"
print(flags(affected))
print(flags(pid for pid in affected if any("lib" in t["kind"] for t in members[pid]["targets"])))
') || scopes=$'--workspace\n--workspace'
scope=$(sed -n 1p <<<"$scopes")
docs=$(sed -n 2p <<<"$scopes")
echo "testing: $scope"

if command -v cargo-nextest >/dev/null; then
  cargo nextest run $scope --locked --no-fail-fast --no-tests=pass
  [ "$docs" = --doc-none ] || cargo test $docs --locked --doc
else
  cargo test $scope --locked
fi
