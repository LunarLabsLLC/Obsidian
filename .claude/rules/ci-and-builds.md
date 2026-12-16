---
paths:
  - ".shipyard/**"
  - ".github/**"
  - "scripts/**"
  - "deploy/**"
  - "lefthook.yml"
---

# CI, releases, and build infrastructure

Shipyard (`.shipyard/pipeline.yml`) provides the required `shipyard` status check for pull requests.

## Mandatory invariants

- **Never build or run tests on the maintainer's PC.** Use Boat VMs (`boat new`, `boat push`, `boat exec`, `boat delete`) or `remote-build`. Reuse one VM per task and delete every VM when done. Never enable paid Boat starts or change plans without maintainer approval.
- **Pin third-party CI actions to full commit SHAs.** Never reference mutable tags (`@v4`, `@main`) in `.github/workflows/`.
- **Never weaken security gates.** Never disable or bypass `gitleaks`, `trivy`, `commitlint`, `cargo deny`, or `lefthook` (`--no-verify` and `LEFTHOOK=0` are forbidden). Narrow exceptions belong in `.trivyignore.yaml`, `.gitleaks.toml`, or `deny.toml` with a clear rationale and expiry.
- **Never tag, release, or deploy without explicit authorization.** `semantic-release` is the only tagger once releases exist.
- **Shipyard pipeline changes.** Stored pipelines sync from `main` via `.github/workflows/shipyard-pipeline-sync.yml` after merge. Validate `.shipyard/pipeline.yml` changes against the Shipyard job schema on Boat before pushing.
- **Zero code comments** in shell and Python scripts (keep existing version-tag comments beside pinned action SHAs in `.github/workflows/` if already present).
