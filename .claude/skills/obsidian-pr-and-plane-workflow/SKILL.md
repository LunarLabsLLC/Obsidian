---
name: obsidian-pr-and-plane-workflow
description: Git commits, branch naming, lefthook gates, Shipyard CI, PR hygiene, and Scala Suite Plane (OBS-*) issue tracking for Obsidian. Use whenever committing, pushing, opening or merging PRs, or updating GitHub and Plane trackers.
---

# Obsidian PR, Shipyard CI, and Plane workflow

## Branches and commits

- **Allowed branch prefixes:** `feat/`, `fix/`, `security/`, `refactor/`, `docs/`, `chore/`, `release/`.
- **Commit identity (mandatory on every commit):**
  ```bash
  git -c user.name=ohemilyy -c user.email=luna@pawful.dev commit -m "..."
  ```
- **Conventional Commits 1.0.0** (enforced by `.commitlintrc.json`):
  - Types: `feat`, `fix`, `perf`, `refactor`, `security`, `docs`, `style`, `test`, `build`, `ci`, `chore`, `revert`.
  - Lowercase header, at most 72 characters (PR titles at most 65 characters), body lines at most 100 characters.
  - Use `!` or `BREAKING CHANGE:` for breaking changes.
  - **No AI attribution, no `Co-Authored-By`, no trailers, and no local filesystem paths** in commit messages or PR descriptions.
  - Reference the GitHub issue (`Refs #N`) and Plane identifier (`OBS-N`) in the commit body or PR description.

## Updating branches and running hooks

- Always update PR branches by merging `origin/main` (`git -c user.name=ohemilyy -c user.email=luna@pawful.dev merge origin/main`). Never rebase or force-push shared PR branches.
- Copy `lefthook-local.yml` into your worktree root before committing or pushing so hooks run on `remote-build` instead of the maintainer's PC.
- Never use `--no-verify` or `LEFTHOOK=0`.
- Run `gitleaks git --log-opts="origin/main..HEAD" --no-banner --redact .` before every push.

## Shipyard CI and merging

- Shipyard (`.shipyard/pipeline.yml`) posts the required `shipyard` commit status. Ignore CodeRabbit comments.
- Always check `headRefOid`, `mergeStateStatus`, and the `shipyard` status for the **current head SHA** before merging (earlier superseded runs can report late passes on old commits).
- Pass `--match-head-commit <SHA>` to `gh pr merge`. Use `--squash` for single PRs, or `--merge` for multi-PR merge trains so GitHub closes all constituent PRs as merged.
- Never push, publish, deploy, or tag a release without explicit maintainer authorization (`semantic-release` is the sole tagger).

## Plane (`OBS`) and GitHub issue updates

- Track work in Scala Suite Plane project `OBS` (`25351663-7ae7-4460-b69b-afe6a7f23e84`), using the API key in `~/.config/obsidian/plane-api-key` (never print or commit it).
- Move an item to `In Progress` when work starts and record the branch.
- After every PR open, push, verification run, or merge, comment on both the GitHub issue and the same Plane item with commit/PR links, **actual** checks run and their results, and what remains open.
- When posting Plane comments with `external_id`, keep every `external_id` globally unique across all work items (for example suffixing `-obs<N>`) to avoid HTTP 409 conflicts.
- Mark a Plane item `Done` only after its full scope lands on `main` and required verification passes.
