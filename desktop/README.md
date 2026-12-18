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

## SSH signing approval and OS-auth fallback (`#257`)

When an external client requests an SSH signature over the desktop agent socket, the Rust backend (`desktop/src-tauri/src/vault/ssh_approval.rs` and `ssh_agent.rs`) binds a single-use pending approval to the exact signing bytes, key identity and revision, flags, lock generation, and deadline. Private keys and signing bytes stay inside Rust.

Per-platform reauthentication and fallback definition:

| Platform | Implemented today | Planned native OS auth | Fallback |
| --- | --- | --- | --- |
| Linux | In-app approval dialog (`SshApprovals.tsx`) with fresh master-password (or account password + Secret Key) reauthentication per signing request | Polkit / platform biometric prompt when available | Fresh master-password (or account password + Secret Key) reauthentication inside the app |
| Windows | Same single-use request-bound reauthentication in Rust | Windows Hello user verification (`#422`) | Fresh master-password (or account password + Secret Key) reauthentication inside the app |
| macOS (`apple/`) | Native SwiftUI app tracks Touch ID integration (`#257`, `#436`) | Touch ID / LocalAuthentication | Fresh master-password (or account password + Secret Key) reauthentication |

Denial, expiry, vault lock, wrong credentials, or key modification invalidates the pending request; approved requests are consumed before signing so a decision can never be replayed.

## Limitations in this version

- Windows Hello unlock without master password (`#422`), NSIS installer packaging, and full GNOME/KDE real-hardware validation (`#81`, `#425`) remain in progress.
- Visual design changes belong to `obsidian-design` (`AGENTS.md`).
- Nothing is released, externally audited, or production ready yet.
