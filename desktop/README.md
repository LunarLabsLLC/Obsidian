# Obsidian desktop (`desktop/`)

Cross-platform desktop client for **Windows and Linux**, built with Tauri 2 (`desktop/src-tauri/`) and a React + TypeScript frontend (`desktop/src/`). macOS uses the native SwiftUI app in [`apple/`](../apple/README.md).

## Architecture

- **`desktop/src-tauri/`**: Rust backend linking `obsidian-vault`, `obsidian-keys`, `obsidian-sync`, `obsidian-keystore`, `obsidian-portal`, and `obsidian-ssh`. Vault decryption, private keys, SSH signing approvals, OS lock/suspend watchers, and private file ACL writes stay in Rust.
- **`desktop/src/`**: React 19 UI communicating with the Rust backend through allowlisted Tauri IPC commands.
- **`desktop/e2e/`**: Playwright end-to-end tests covering unlock, vault CRUD, security center findings, maintenance banners, and handoff flows.
- **`desktop/flatpak/`**: Linux Flatpak staging notes (see [desktop/flatpak/README.md](flatpak/README.md)).
- **`desktop/packaging/`**: Linux `.deb` / AppImage packaging scripts, WebKitGTK AppImage rebuild policy, and Flatpak browser native-messaging notes (see [desktop/packaging/README.md](packaging/README.md)).

## Development scripts

Frontend tooling uses Bun (pinned version in `.shipyard/versions`):

```bash
cd desktop
bun install --frozen-lockfile
bun run lint
bun run typecheck
bun run test
bun run build
bun run e2e
```

Rust backend checks:

```bash
cd desktop/src-tauri
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

## Limitations in this version

- Windows Hello unlock without master password (`#422`), NSIS installer packaging, and full GNOME/KDE real-hardware validation (`#81`, `#425`) remain in progress.
- Visual design changes belong to `obsidian-design` (`AGENTS.md`).
- Nothing is released, externally audited, or production ready yet.
