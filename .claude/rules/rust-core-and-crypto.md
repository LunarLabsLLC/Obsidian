---
paths:
  - "core/**"
  - "spec/**"
---

# Rust core, cryptography, and test vectors

All cryptographic operations, vault serialization, key hierarchy logic, and sync protocol encoding belong in `core/crates/` and are shared across CLI, desktop, mobile (`obsidian-ffi`), and browser (`obsidian-wasm`).

## Mandatory invariants

- **No custom cryptographic primitives or protocols.** Use reviewed crates already pinned in `Cargo.toml` (`obsidian-crypto`, `obsidian-keys`). Never invent ad-hoc MACs, KDFs, or nonces.
- **Zero-knowledge server boundary.** Plaintext vault contents, item secrets, unwrapped private keys, and recovery material must never cross into sync payloads, server logs, error strings, or telemetry.
- **Zeroize sensitive buffers.** Secret key types wrap memory with `zeroize` / `Zeroizing`, omit `Debug` and `Display` (or redact explicitly), and are covered by `core/crates/obsidian-keys/tests/secret_types.rs` when adding new key material.
- **Canonical CBOR only.** Encode and decode protocol structures through `obsidian_sync::cbor` (`encode`, `decode_canonical`, `validate_canonical`). Sort map keys canonically and reject trailing bytes, duplicate keys, or non-minimal integers.
- **Zero code comments.** Names and structure carry meaning (`AGENTS.md`). Do not add comments in Rust source files.
- **Fuzz targets stay green.** When changing core APIs, decoders, or error types, verify `core/fuzz` compiles (`cargo check --locked --manifest-path core/fuzz/Cargo.toml` on Boat or `remote-build`).
- **Deterministic test vectors.** When adding or changing a wire or signing format, pin canonical vectors and negative refusal cases under `spec/vectors/` and verify them with `spec/tools/check_vectors.py` and `spec/tools/check_signatures.py`.
- **Security authority.** Any security-sensitive change or security statement requires verification by `obsidian-engineering` (Claude Opus 5.5) before it counts.
