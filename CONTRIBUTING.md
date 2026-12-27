# Contributing to Obsidian

Obsidian is in Phase 1 (design and security foundation). The only code is the shared Rust core in `core/`, copied from Astra and in development. Read [AGENTS.md](AGENTS.md) first; it is the source of the rules summarised here. Phases are in [ROADMAP.md](ROADMAP.md).

Obsidian is licensed under the [LunarLabs Open Source License (LOSL), version 1.0](LICENSE). Contributions are accepted under the same license.

## Commits

[Conventional Commits 1.0.0](https://www.conventionalcommits.org/en/v1.0.0/).

| Rule | Value |
| --- | --- |
| Types | `feat` `fix` `perf` `refactor` `security` `docs` `style` `test` `build` `ci` `chore` `revert` |
| Header | Lowercase, imperative, at most 72 characters |
| Breaking change | `!` after the type or scope, or a `BREAKING CHANGE:` footer |
| Trailers | No co-author trailers or tool attribution |

## Branches and pull requests

- Branch prefixes: `feat/`, `fix/`, `security/`, `refactor/`, `docs/`, `chore/`, `release/`.
- The pull request title is a Conventional Commit header.
- The body covers summary, implementation, testing evidence, security considerations and breaking changes.
- Report only checks that actually ran, with their result.

## Tooling

Installed from the Scala Studios toolkit on 2026-12-02. Run `lefthook install` once after cloning; it needs `lefthook`, `gitleaks` and the Rust toolchain pinned in `rust-toolchain.toml`.

Common tasks live in `maidfile` and run with [Maid](https://github.com/theMackabu/maid) (`cargo install maid --locked`). `maid --list` shows them; `maid ci` runs formatting, clippy, tests, cargo-deny and the extension and desktop checks.

| Tool | Where | Role |
| --- | --- | --- |
| lefthook | `lefthook.yml`, `.lefthook/` | `pre-commit`: gitleaks on staged files, sensitive-file check, `cargo fmt --check`. `commit-msg`: commitlint. `pre-push`: the scripts in `.lefthook/pre-push/`, which run clippy and tests whatever the pushed range contains |
| commitlint | `.commitlintrc.json` | Commit messages and pull request titles |
| Gitleaks | `.gitleaks.toml` | Staged files in pre-commit, full history in CI |
| Trivy | `trivy.yaml`, `.trivyignore.yaml` | Filesystem and configuration scan in CI |
| cargo-deny | `deny.toml`, `deny-bindgen.toml` | Licenses, advisories and sources in CI |
| Syft, Cosign | `.syft.yaml`, `release.yml` | SBOMs, signing of release checksums |
| semantic-release, git-cliff | `.releaserc.json`, `cliff.toml` | Versioning and changelog. Never tag, bump versions or edit the changelog by hand |
| Advisory job | `.shipyard/jobs/advisories.sh`, `.shipyard/pipeline.yml` | Nightly cargo-deny and `bun audit` checks on main; it reports findings and changes nothing. Dependency bumps are made by a person or by an agent on request, in a normal pull request |

CI runs on Shipyard from `.shipyard/pipeline.yml`, which posts one `shipyard` status to each commit and pull request. On a pull request each area job skips itself when its files did not change, and `ci-ok` gates the run.

As a trial, `.github/workflows/ci.yml` runs the same `.shipyard/jobs` scripts for the Linux jobs on GitHub-hosted runners. The `shipyard` status stays the required check, and the commit and pull request title check runs only there. Only pushes to `main` write the GitHub caches.

Fuzz targets live in `core/fuzz` and need cargo-fuzz and a nightly toolchain: `cargo +nightly fuzz run --fuzz-dir core/fuzz otpauth_parse core/fuzz/corpus/otpauth_parse core/fuzz/seeds/otpauth_parse`. The `fuzz` job in `.shipyard/pipeline.yml` runs every target daily or by hand and is not part of `ci-ok`.

Never use `--no-verify`. Never disable or weaken a scanner or check to make a pipeline pass. Pin third-party CI actions to full commit SHAs.

## Code rules

| Rule | Detail |
| --- | --- |
| No code comments | Names carry meaning. Only exception: `@author Luna` and `@date` on Kotlin and Java classes |
| Layout | Group source into subpackages by concern; tests mirror the source tree |
| Reuse | Search this repository and sibling Scala Studios repositories before adding a component, helper or type |
| One core | Proposed (ADR 0001): crypto, parsing, sync and merge logic live in the Rust core only |

## Security rules

- Never implement cryptographic primitives or invent protocols. Reviewed libraries only.
- The key hierarchy is documented and approved before any vault code is written.
- The server never receives plaintext vault contents, secrets, private keys or recovery material.
- No secrets or vault data in logs, analytics, crash reports, telemetry or audit logs.
- No real credentials in code, tests, fixtures, issues or documentation. Never commit real credential exports, `.env` files or proprietary reference material. Fixtures use obviously made-up values.
- Never claim anything is hardware-backed, audited, tested or production ready without proof in this repository.
- Report vulnerabilities as described in [SECURITY.md](SECURITY.md), not in public issues.

## Feature readiness

Tracked in `docs/status.md` (local). A level is claimed only with code and tests in this repository that prove it.

| Level | Meaning |
| --- | --- |
| Planned | Written down only. Every feature is here today |
| In development | Being built |
| Implemented | Code exists in this repository |
| Tested | Tests in this repository prove it |
| Security reviewed | External review covers the feature, findings fixed |
| Production ready | Highest level, claimed only with proof |

## Roles

Work is split between fixed model roles; see the table in [AGENTS.md](AGENTS.md#model-delegation).

| Role | Owns |
| --- | --- |
| Design authority | All UI and UX, branding, design system, visual QA |
| Engineering authority | Architecture, cryptography, security, all code, CI and releases; final say on security-sensitive implementation and verification of security documents |
| Technical docs | Architecture, API, security, deployment, migration and contributor documentation |
| Routine docs | README edits, changelog text, formatting, maintenance |

## Approval needed from a maintainer

Major branding changes, the initial design direction, the license, irreversible architecture choices, anything that weakens security, paid external services, production deployments, destructive repository operations. Do not push, publish, deploy or release without explicit authorization.

## Documentation

`docs/` is local and gitignored until a maintainer decides to publish it. Do not commit it.
