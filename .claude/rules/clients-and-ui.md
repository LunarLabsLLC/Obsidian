---
paths:
  - "desktop/**"
  - "extension/**"
  - "android/**"
  - "apple/**"
  - "web/**"
---

# Client surfaces and design authority

All client apps are thin shells over the shared Rust core (`obsidian-vault` / `obsidian-ffi` / `obsidian-wasm`).

## Mandatory invariants

- **Design authority owns visual UI.** Engineering must not invent layouts, redesign components, or add UI outside the approved design system. Route visual or UX changes to `obsidian-design` (Claude Fable 5.2).
- **Zero code comments.** Do not add comments in TypeScript, JavaScript, CSS, Rust, or Swift files. The sole exception in `AGENTS.md` is `@author Luna` and `@date` on Kotlin and Java classes.
- **Locking and secret lifetimes.** Locking a vault must immediately drop revealed values, unsaved drafts, pending unlock state, and pending signing/passkey approvals. Late async responses arriving after a lock generation advance must be discarded.
- **Extension security boundary.** Content scripts and MAIN-world hooks treat web pages as hostile. Bind frame actions, save prompts, and passkey ceremonies to `(tabId, frameId, documentId, origin, vaultEpoch)` and validate origins in the background using the sender metadata, never page-supplied strings.
- **Desktop and FFI boundary.** Private keys, SSH signing payloads, and vault decryption stay inside Rust (`desktop/src-tauri` or `obsidian-ffi`). Only redacted metadata and explicit user-requested fields cross to the webview or UI layer.
- **No local builds or tests.** Run `bun`, `cargo`, Gradle, Playwright, and emulator checks on Boat VMs or `remote-build`, never on the maintainer's PC.
