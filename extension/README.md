# Obsidian browser extension (`extension/`)

Manifest V3 browser extension for Chromium-based browsers (Chrome, Edge, Brave) and Firefox, backed by `obsidian-wasm`.

## Architecture

- **`extension/src/background/`**: Service worker / background state, WASM vault unlock and reindexing, lock-epoch cancellation, save/update prompt state, passkey ceremony orchestration, and sender-origin validation.
- **`extension/src/content/`**: Content scripts for form detection, inline autofill menu, concealed-password checks, Permissions-Policy gate, and token-bound MAIN-world passkey bridge.
- **`extension/src/frames/`**: Isolated extension iframes for the inline menu, save prompt, and update prompt.
- **`extension/src/popup/`**, **`setup/`**, **`settings/`**, **`offscreen/`**: Extension UI surfaces and offscreen document helpers.
- **`extension/test/unit/`** and **`extension/test/e2e/`**: Unit tests and Chromium + Firefox browser end-to-end tests.

## Building and testing

Build the WASM bundles first (`core/crates/obsidian-wasm/build.sh`), then run Bun scripts from `extension/`:

```bash
cd extension
bun install --frozen-lockfile
bun run lint
bun run typecheck
bun run test
bun run build
bun run test:browsers
```

## Limitations in this version

- Native-messaging unlock with the desktop app (`#36`) and the passkey approval UI (`#37`, design-owned) remain open.
- Save-prompt site exclusions are stored in the extension's local IndexedDB so they can be read while locked (see [SECURITY.md](../SECURITY.md)).
- Safari uses the Apple app extension target (`#38`), not this MV3 bundle.
- Nothing is released, externally audited, or production ready yet.
