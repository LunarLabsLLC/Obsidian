# Agent instructions

Read this before changing anything in this repository.

## Product

Obsidian is a free and open-source, cross-platform password manager and credential management platform by Scala Studios (developer, publisher and copyright holder). Tagline: "Your secrets. Your control." Suggested domain `obsidian.scala.gg`. Product and UI/UX reference: Proton Pass. Self-hosting reference: Vaultwarden, for functionality only, never its UI.

Obsidian works fully without Halo, Astra or any Scala Studios cloud service. Those integrations are optional and loosely coupled.

Status: Phase 0 (discovery). The only code is the core crates copied from Astra (`core/UPSTREAM.toml`); no Obsidian feature is implemented. Never describe a feature as working, tested, hardware-backed, audited or production ready unless code and tests in this repo prove it. Feature readiness lives in `docs/status.md` with the levels Planned, In development, Implemented, Tested, Security reviewed, Production ready.

## Model delegation

Roles are fixed for the whole lifecycle. Verify a model is available (`orchestrator_capabilities`) before delegating to it, and never claim a model ran when it did not. If a model is unavailable, say so; do not silently substitute another.

| Role | Model | Effort | Owns | Agent file |
| --- | --- | --- | --- | --- |
| Design authority | Claude Opus 5.6 (`claude-opus-5-6`) for now, not Fable | xhigh | All UI/UX: branding, logo, icons, design system, tokens, themes, every app surface (web, desktop, mobile, tablet, extension, org admin, instance admin, marketing), onboarding, flows, typography, spacing, accessibility, motion, error/loading states, visual QA of running builds | `.claude/agents/obsidian-design.md` |
| Engineering authority | Claude Opus 5.5 (`claude-opus-5-5`) | high | Architecture, stack, cryptography, security, backend, application and frontend logic, databases, extension functionality, platform integrations, auth, infra, performance, tests, CI/CD, releases, code review, vulnerability remediation | `.claude/agents/obsidian-engineering.md` |
| Technical docs | Claude Sonnet 5.5 (`claude-sonnet-5-5`) | high | Architecture docs, API reference, security docs, onboarding, deployment and self-hosting guides, migration guides, contributor docs, ADRs | `.claude/agents/obsidian-docs.md` |
| Routine docs | Claude Haiku 5.5 (`claude-haiku-5-5`) | medium | README edits, changelog and release-note text, formatting, typos, docs maintenance | `.claude/agents/obsidian-docs-light.md` |

- Delegate with T3 `delegate_task` on the Claude provider with the model and `effort` option above.
- Engineering never makes substantial visual decisions, redesigns components or adds UI outside the design system. A needed UI change becomes a design task.
- Design never overrides a security decision. Opus has final authority on security-sensitive implementation; usability/security conflicts are resolved jointly and recorded in an ADR.
- Design reviews screenshots of actually running builds, not only documents. A passing build is not a passing design.
- Opus verifies every security-related document and security sentence before it counts.

## Design source

- The design lives in the owner's Paper file ["Obsidian"](https://app.paper.design/file/01MAFQPCE1T9F8T4T4DCX6DF9C). Do design work in Paper, never in Figma. Every UI must match it.
- When a design needs to change or something is missing, show the owner the proposed change and get a yes before editing Paper. Then update Paper first and the apps after it.
- Never claim a match without a side-by-side of the running app and the Paper screen.

## Approval gates

Ask a maintainer before: major branding changes, finalizing the initial design direction, selecting the final license, irreversible architecture choices, anything that weakens security, paid external services, production deployments, destructive repository operations. Routine, reversible engineering decisions are made and documented without asking.

## Conventions

- Commits: Conventional Commits 1.0.0, enforced by commitlint (`.commitlintrc.json`) (`feat` `fix` `perf` `refactor` `security` `docs` `style` `test` `build` `ci` `chore` `revert`), lowercase, header at most 72 characters, `!` or `BREAKING CHANGE:` for breaking changes. Commit identity `ohemilyy <luna@pawful.dev>`. No AI attribution or co-author trailers.
- Branches: `feat/`, `fix/`, `security/`, `refactor/`, `docs/`, `chore/`, `release/`.
- Tooling follows the Scala Studios standard in `~/Projects/devdocs/guides/`: commitlint + lefthook, git-cliff, semantic-release (the only tagger), Trivy + Gitleaks, Syft SBOMs, Cosign. Never tag, bump versions or edit the changelog by hand once releases exist.
- Hooks: lefthook (`lefthook.yml`). Run its `pre-commit` and `pre-push` commands before claiming work is done. Never use `--no-verify`. Report only checks that actually ran, with their result.
- CI: Shipyard runs `.shipyard/pipeline.yml`; its `shipyard` status is the check a pull request must pass (ADR 0007, #125).

## Security

- Zero-knowledge: the server never receives plaintext vault contents, secrets, private keys or recovery material.
- Never implement cryptographic primitives or invent protocols. Use reviewed libraries only. The key hierarchy is documented before vault code is written.
- Never send secrets or vault data to logs, analytics, crash reports or telemetry. Audit logs never contain secret values.
- Never commit secrets, real credential exports, `.env` files or proprietary reference material (the Proton Pass screenshots stay outside the repo).
- Never disable or weaken Gitleaks, Trivy, commitlint or CI to make a pipeline pass. Exceptions go in `.trivyignore.yaml` or `.gitleaks.toml` with a statement, a narrow path and an expiry. Pin third-party CI actions to full commit SHAs.
- Never make unsupported security claims (hardware-backed, audited, revocation erases copies, view-only prevents copying).

## Sources of truth

`docs/` holds the PRD, parity matrix, threat model, architecture, ADRs, design and status. It is local and gitignored by the owner's rule until a maintainer decides to publish it.

## Code rules

- No code comments. Names carry meaning. The only exceptions: `@author Luna` and `@date` on Kotlin and Java classes, and one-line `shortcut: <the limit>, <when to upgrade>` markers for deliberate shortcuts.
- Group source into subpackages by concern; tests mirror the source tree.
- Reuse before writing: search the codebase and sibling Scala Studios repos before adding a component, helper or type.
- Agents may use the Ponytail core skill (`skills/ponytail/SKILL.md`, pinned to commit `c01848810e995f356b91dfcf5d1d24fa8c5dda67`). Never install its plugin hooks or `/ponytail-task-to-pr`; use `/ponytail-review` only as an extra pass, never as the deciding review.

## Issue tracking

Track work in the [Obsidian project in Scala Suite Plane](https://plane.scala.gg/scala-suite/projects/25351663-7ae7-4460-b69b-afe6a7f23e84/issues/), project key `OBS`. Use one work item per issue. Link the original GitHub issue when continuing existing work. GitHub remains the host for source, pull requests, reviews, and CI.

- When work starts, move the Plane item to In Progress and add the branch.
- After each push, PR change, verification run, or merge, update the same item with the current commit or PR, check results, and the next unresolved criterion. Keep blocked work visible and name the dependency or decision.
- Move an item to Done when its acceptance criteria are verified on `main` or the item is otherwise resolved. A push or partial merge is a progress update.
- Reference the Plane identifier in commit bodies and PR descriptions. Preserve a legacy GitHub issue link where it gives useful history. Keep credentials and private fixture data out of tracker entries.
- The [GitHub issue workflow](.github/workflows/plane.yml) reuses or creates the Plane item on issue open and reopen and posts one GitHub backlink. It uses the `github` external source and `ScalaStudios/Obsidian#N` external ID. Configure the dedicated `OBSIDIAN_PLANE_API_KEY` repository secret.
- When migrating GitHub history, include open and closed issues and each comment. Preserve attribution, dates, and source links. Deduplicate issues by repository and issue number, and comments by repository, issue number, and comment permalink or ID.

## Builds

- Never build, compile or run test suites on the maintainer's PC. Builds, lefthook hooks and tests run on [Boat](https://boat.dev) VMs with the `boat` CLI. Read the [Boat docs](https://docs.boat.dev) and the [CLI reference](https://docs.boat.dev/cli-reference) before using it.
- Save sandbox starts: create one VM, `boat push` the checkout into it and run jobs with `boat exec`. `boat run` spends one start per call. Delete your own VMs when done.
- Never enable paid extra starts or change the Boat plan without a maintainer's approval. If starts run out, use `remote-build` on the build server, never the PC, and say so.

## Boundaries

Do not push, publish, deploy or release without explicit authorization from a maintainer.
