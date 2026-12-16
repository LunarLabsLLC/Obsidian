# Claude hooks

Git-level verification hooks live in [`lefthook.yml`](../../lefthook.yml) (`gitleaks`, `sensitive-files`, `cargo fmt`, `commitlint`, `cargo clippy`, `cargo test`, and extension checks). Keep heavy build and test commands inside `lefthook.yml` (backed by Boat VMs or `remote-build` via `lefthook-local.yml`), not inside local `.claude/hooks/` scripts, so builds never execute on the maintainer's PC.

If a lightweight, read-only Claude hook is added here later (for example checking staged doc drift or verifying that new migrations do not collide), document its trigger and exit behavior in this file and keep it free of local builds or secrets.
