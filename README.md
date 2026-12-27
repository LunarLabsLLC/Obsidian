<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/brand/lockup-horizontal-on-dark.svg">
  <img src="assets/brand/lockup-horizontal.svg" height="40" alt="Obsidian">
</picture>

Your secrets. Your control.

Obsidian is a free and open-source, cross-platform password manager and credential management platform by Scala Studios.

## Status

Obsidian is in active pre-release development. Nothing is released, externally audited, or production ready yet. See [ROADMAP.md](ROADMAP.md) for phase exit criteria.

## Repository layout

| Path | Component | Documentation |
| --- | --- | --- |
| `core/` | Shared Rust cryptography, vault store, sync protocol, SSH, passkey, FFI, and WASM crates | [core/README.md](core/README.md) |
| `cli/` | Command-line vault client (`obsidian`), secret injection (`run`), and import/export | [cli/README.md](cli/README.md) |
| `server/` | Self-hostable zero-knowledge sync server (`obsidian-server`, SQLite and PostgreSQL) | [server/README.md](server/README.md), [server/SELF_HOSTING.md](server/SELF_HOSTING.md) |
| `desktop/` | Windows and Linux desktop app (Tauri 2 + React over the Rust core) | [desktop/README.md](desktop/README.md), [desktop/flatpak/README.md](desktop/flatpak/README.md) |
| `extension/` | MV3 browser extension for Chromium and Firefox (WASM core) | [extension/README.md](extension/README.md) |
| `apple/` | iOS, iPadOS, and macOS app (SwiftUI over UniFFI) | [apple/README.md](apple/README.md) |
| `android/` | Android phone and tablet app (Kotlin + Compose over UniFFI) | [android/README.md](android/README.md) |
| `web/share/` | Static share-link viewer | — |
| `spec/` | Cross-implementation test vectors and independent Python verifiers | [core/README.md](core/README.md#test-vectors-and-fuzzing) |
| `deploy/docker/` | Container image and Docker Compose deployment files | [server/SELF_HOSTING.md](server/SELF_HOSTING.md) |

## Principles

- Zero-knowledge end-to-end encryption: the sync server stores ciphertext, public keys, signed logs, and wrapped keys; it never receives plaintext vault contents, secrets, or unwrapped private keys.
- One shared Rust core across CLI, desktop, mobile, and browser surfaces.
- Self-hostable as a single binary with SQLite or PostgreSQL.
- Works fully without Halo, Astra, or any Scala Studios cloud service.
- No paywalled essentials.

## Documentation and governance

- [SECURITY.md](SECURITY.md): vulnerability disclosure policy, zero-knowledge model, and known limits
- [CONTRIBUTING.md](CONTRIBUTING.md): commit, branch, security, and review rules
- [ROADMAP.md](ROADMAP.md): phases and exit criteria
- [AGENTS.md](AGENTS.md): product, engineering, and model-delegation rules
- `.claude/`: path-scoped rules, skills, and role definitions for Claude Code

## License

Copyright © 2026 LunarLabs LLC and contributors. Licensed under the [LunarLabs Open Source License (LOSL), version 1.0](LICENSE).
