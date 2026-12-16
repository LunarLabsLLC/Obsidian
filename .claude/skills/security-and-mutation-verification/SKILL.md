---
name: security-and-mutation-verification
description: Proving security guards, negative tests, cryptographic test vectors, and secret-hygiene rules in Obsidian. Use when implementing or reviewing security-sensitive code, protocol verifiers, CI guards, or vector files.
---

# Security checks, test vectors, and mutation verification

Obsidian treats every security claim as unproven until code, negative tests, and verification runs in this repository demonstrate it.

## Red-then-green mutation checks

A passing negative test is only meaningful if it actually fails when the production guard it tests is weakened. For security guards (authorization checks, signature/hash/epoch checks, CI guards, origin/policy checks):

1. Run the unmodified test suite on a Boat VM and confirm green.
2. Temporarily disable or weaken **one single guard or conjunct** on the Boat VM (never commit mutations).
3. Re-run the targeted test and verify it goes **red** with an assertion tied specifically to that guard (not accidentally failing because of an unrelated earlier check).
4. Restore the file and confirm the full suite is green again.
5. Record the mutation table (test name, single mutation applied, red/green result) in the PR description or comment.

## Test vectors and independent verifiers

Protocol and key formats under `core/crates/` are pinned in `spec/vectors/` and verified independently in Python:

- `spec/tools/check_vectors.py`: verifies canonical CBOR layout, digests, AADs, fingerprints, and refusal cases.
- `spec/tools/check_signatures.py`: independently verifies Ed25519 signatures and signing inputs.

Whenever a wire format or refusal boundary changes:
- Add deterministic positive and negative vectors in `spec/vectors/<domain>/<name>.json`.
- Replay every accept and refusal vector in Rust tests.
- Extend `spec/tools/check_vectors.py` and `spec/tools/check_signatures.py` and run them on Boat.

## Secret hygiene and claim discipline

- Before every push, scan the branch range:
  ```bash
  gitleaks git --log-opts="origin/main..HEAD" --no-banner --redact .
  ```
- Never commit real credentials, `.env` files, real exports, or proprietary reference screenshots.
- Never claim a feature is hardware-backed, externally audited, production ready, or that revocation erases prior copies or view-only stops copying.
- **Authority boundary (`AGENTS.md`):** `obsidian-engineering` (Claude Opus 5.5) has final authority on security-sensitive implementations and verifies every security-related document and security sentence before it counts. Mechanical checks by other models do not replace Opus review.
