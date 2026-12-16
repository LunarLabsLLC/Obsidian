---
name: writing-obsidian-rust
description: Rust workspace conventions for Obsidian crates in core/, cli/, server/, and desktop/src-tauri/. Use when adding or modifying Rust modules, cryptographic wrappers, CBOR wire types, error types, or tests.
---

# Writing Rust in Obsidian

## Workspace layering

Obsidian keeps all domain logic, cryptography, parsing, sync, and merge behavior in `core/crates/`:

- `obsidian-crypto`: audited/reviewed cryptographic primitives (XChaCha20-Poly1305, Argon2id, HKDF, Ed25519, X-Wing HPKE suite 2, OPAQUE). Never add custom primitives.
- `obsidian-keys`: account identity keys, directory entries, vault key wrapping, share grants, membership log, service account grants, emergency access grants, organization genesis/policy/recovery.
- `obsidian-account`: account IDs, master password + 128-bit Secret Key derivation, root key slots, recovery kit.
- `obsidian-model`: vault items, custom fields, display text normalization.
- `obsidian-vault`: encrypted SQLite local store, commits, sync state, registry, backups, attachments.
- `obsidian-sync`: canonical CBOR codec (`obsidian_sync::cbor`), signed request proofs, pairing, maintenance, share links, and sync HTTP request/response builders.
- `obsidian-http`: guarded HTTP client (connect-time loopback/unspecified peer refusal, zero redirects, response-size caps, proxy handling) shared by `cli` and `obsidian-ffi`.
- `obsidian-keystore`, `obsidian-portal`, `obsidian-ssh`, `obsidian-otp`, `obsidian-passkey`, `obsidian-generator`, `obsidian-import`, `obsidian-security`: domain and platform-adapter crates.
- `obsidian-ffi` (UniFFI for Android/Apple) and `obsidian-wasm` (WASM for browser extension): thin FFI wrappers keeping secrets inside Rust.

Search existing crates and sibling Scala Studios repos before introducing a new type or helper.

## Non-negotiable code rules

- **Zero code comments.** Names carry meaning. Do not leave `//`, `/* */`, or doc comments in Rust files (`AGENTS.md`).
- **Group source into subpackages by concern; mirror the source tree in `tests/`.**
- **Protect every secret type:**
  - Wrap key bytes and plaintexts in `zeroize::Zeroizing` or derive `ZeroizeOnDrop`.
  - Never derive `Debug`, `Display`, or `Clone` on raw private/symmetric keys unless explicitly redacted or intentionally copyable.
  - Add trait assertions in `core/crates/obsidian-keys/tests/secret_types.rs` for new secret key types.
  - Never interpolate secrets, vault values, keys, or database URLs into `Display`, `Debug`, `tracing`, or error variants.
- **Canonical CBOR for every wire/signed object:**
  - Struct fields MUST be declared in RFC 8949 canonical map key order (shortest key length first, then bytewise lexicographic order).
  - Decode strictly through `obsidian_sync::cbor::decode_canonical(bytes, MAX_LEN)` and assert canonical round-trip in unit tests.
  - Domain-separate every hash and signature with a versioned `"obsidian/v1/..."` (or `"obsidian/v2/..."`) label constant.

## Verification checklist (run on Boat or `remote-build`)

1. `cargo fmt --all --check`
2. `cargo clippy --all-targets --locked -- -D warnings`
3. Focused crate tests (`cargo test --locked -p <crate>`)
4. If any public core API, CLI flag, protocol codec, or error enum changed: `cargo check --locked --manifest-path core/fuzz/Cargo.toml`
5. Full `cargo test --locked` (also enforced by `lefthook` `pre-push`)
