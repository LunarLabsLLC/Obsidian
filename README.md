<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/brand/lockup-horizontal-on-dark.svg">
  <img src="assets/brand/lockup-horizontal.svg" height="40" alt="Obsidian">
</picture>

Your secrets. Your control.

Obsidian is a free and open-source, cross-platform password manager and credential management platform by Scala Studios.

## Status

Phase 1: design and security foundation. The only code is the shared Rust core in `core/`, in development; there are no apps or server yet. Nothing is released, audited or production ready. See [ROADMAP.md](ROADMAP.md).

## Planned platforms

- Desktop: Windows, macOS, Linux
- Browser: Chrome, Edge, Brave, Firefox, Safari
- Mobile and tablet: iOS, iPadOS, Android
- Command line and SSH agent
- Web vault

## Principles

- Zero-knowledge end-to-end encryption: the server never receives plaintext vault contents, secrets or private keys.
- Self-hostable as a single binary.
- No paywalled essentials.
- Works fully without any Scala Studios service.

## Documentation

- [ROADMAP.md](ROADMAP.md): phases and exit criteria
- [SECURITY.md](SECURITY.md): security model, known limits and how to report a vulnerability to security@scala.gg
- [CONTRIBUTING.md](CONTRIBUTING.md): commit, branch and review rules
- [AGENTS.md](AGENTS.md): product and engineering rules for this repository

## License

Copyright Scala Studios and contributors. Licensed under the [GNU General Public License, version 3](LICENSE) (`GPL-3.0-only`).
