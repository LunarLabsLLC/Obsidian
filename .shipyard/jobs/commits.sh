#!/usr/bin/env bash
set -euo pipefail

case "$SHIPYARD_GIT_REF" in
  refs/heads/* | refs/tags/*) echo "not a pull request, skipped"; exit 0 ;;
esac

title=$(node --input-type=module -e '
const ref = process.env.SHIPYARD_GIT_REF;
const url = `https://api.github.com/repos/ScalaStudios/Obsidian/pulls?state=open&head=ScalaStudios:${encodeURIComponent(ref)}`;
const res = await fetch(url, { headers: { authorization: `Bearer ${process.env.OBSIDIAN_CI_GITHUB_TOKEN}`, accept: "application/vnd.github+json" } });
if (!res.ok) throw new Error(`GitHub API ${res.status}`);
const pulls = await res.json();
if (pulls.length !== 1) throw new Error(`expected one open pull request for ${ref}, found ${pulls.length}`);
process.stdout.write(pulls[0].title);
')
commitlint() {
  npx --yes -p "@commitlint/cli@$COMMITLINT_VERSION" -p "@commitlint/config-conventional@$COMMITLINT_VERSION" commitlint "$@"
}
printf '%s\n' "$title" | commitlint
commitlint --from "$(git merge-base origin/main HEAD)" --to HEAD
