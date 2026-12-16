---
name: boat-and-remote-builds
description: Running Obsidian builds, tests, PostgreSQL integration suites, extension checks, and desktop checks on Boat VMs or remote-build. Use whenever compiling, formatting, linting, running Cargo/Bun/Gradle tests, or setting up lefthook-local.yml, since local builds on the maintainer's PC are forbidden.
---

# Building and testing Obsidian on Boat and `remote-build`

Never compile, build, or run test suites on the maintainer's PC (`AGENTS.md`). All builds, tests, and `lefthook` hooks run on [Boat](https://docs.boat.dev) sandboxes or on the build server via `remote-build`.

## Choose the right target

| Workload | Preferred runner | Notes |
| --- | --- | --- |
| Quick `cargo fmt`, `cargo clippy`, `cargo test --locked`, `cargo check` | `remote-build` | Reuses cached Cargo registry and target volumes on the build server; spends zero Boat starts |
| Isolated shell/mutation tests, PostgreSQL container tests, browser/extension e2e, Flatpak/AppImage/Android checks | Single Boat VM (`boat new` -> `boat push` -> `boat exec` -> `boat delete`) | One VM per task; delete when finished |
| `lefthook` `pre-commit` and `pre-push` hooks | `lefthook-local.yml` pointing at `remote-build` | Copy the repo's `lefthook-local.yml` into your worktree root before committing or pushing |

## Boat VM workflow (save starts)

Never use `boat run` repeatedly (each call spends a sandbox start). Never enable paid extra starts or change the Boat plan without maintainer approval.

```bash
out=$(boat new --json --name my-task --type default)
id=$(printf '%s\n' "$out" | python3 -c 'import sys,json
for line in sys.stdin:
    d=json.loads(line)
    if d.get("id"):
        print(d["id"]); break')

boat push "$id" /path/to/worktree
boat exec "$id" -- bash -lc 'cd ~/worktree-dirname && ...'
boat delete "$id" --yes
```

Always delete your VM in a `trap` or immediately after finishing, and verify with `boat list` that no leaked sandboxes remain.

## Running Rust + PostgreSQL tests inside Docker on Boat

Match `.shipyard/bin/container.sh` and `.shipyard/jobs/rust.sh` to avoid the two common pitfalls:

1. **`pg_dump` version mismatch or missing binary:** mount `/var/run/docker.sock`, install `docker-cli`, and set `OBSIDIAN_TEST_PG_DUMP="docker exec <pg-container> pg_dump -U postgres obsidian_test"`.
2. **Root uid 0 breaking permission tests:** `a_read_only_file_still_unlocks_with_every_method` fails if `cargo test` runs as root (`0400` permissions are ignored by uid 0). Run Cargo through `.shipyard/bin/unprivileged.sh cargo test --locked`.
3. **Stale migration checksums in a reused Postgres container:** if migration numbers changed, remove and recreate the throwaway Postgres container (`docker rm -f <pg-container>`).

## `remote-build` commands

Run one heavy build at a time per worktree:

```bash
remote-build cargo fmt --all --check
remote-build cargo clippy --all-targets --locked -- -D warnings
remote-build cargo test --locked -p obsidian-keys
remote-build cargo check --locked --manifest-path core/fuzz/Cargo.toml
```

If Boat starts run out, fall back to `remote-build` and state that explicitly in your report. Never run Cargo, Bun, or Gradle builds directly on the maintainer's PC.
