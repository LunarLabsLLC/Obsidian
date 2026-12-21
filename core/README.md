# Obsidian core (`core/`)

All vault cryptography, key hierarchy logic, storage, sync protocol encoding, parsing, and security checks live in `core/crates/` and are shared across `cli/`, `desktop/`, `extension/`, `android/`, and `apple/`.

## Crate map

| Crate | Responsibility |
| --- | --- |
| `obsidian-crypto` | Wrappers around reviewed cryptographic primitives (AEAD, Argon2id, HKDF, Ed25519, X-Wing HPKE suite 2, OPAQUE) |
| `obsidian-account` | Account IDs, master password + 128-bit Secret Key derivation, root key slots, and recovery kits |
| `obsidian-keys` | Account identity keys, directory entries, vault key wrapping, share grants, signed membership log, scoped service-account grants, pre-sealed emergency grants, and org genesis/policy/recovery contracts |
| `obsidian-model` | Vault item models, custom fields, and display text handling |
| `obsidian-vault` | Encrypted local SQLite vault store, commits, sync state, registry, encrypted backups, and attachment handling |
| `obsidian-sync` | Canonical CBOR codec (`obsidian_sync::cbor`), device request proofs, pairing, share links, maintenance handling, and sync API message builders |
| `obsidian-http` | Guarded HTTP client (connect-time loopback and unspecified peer refusal, zero redirects, response-size limits, proxy checks) shared by `cli` and `obsidian-ffi` |
| `obsidian-keystore` | Platform keystore and private file/directory ACL helpers (Linux Secret Service/portal, Windows DPAPI/ACL, macOS Keychain) |
| `obsidian-portal` | Linux XDG Desktop Portal helpers (global shortcuts and bus watchers) |
| `obsidian-generator` | Password, EFF wordlist passphrase, and username generators |
| `obsidian-otp` | HOTP (RFC 4226), TOTP (RFC 6238), and `otpauth://` URI parsing/formatting |
| `obsidian-import` | Importers for Bitwarden, Proton Pass, 1Password, KeePass, LastPass, Dashlane, browser CSVs, Apple Passwords, CSV, and encrypted Obsidian exports |
| `obsidian-passkey` | WebAuthn passkey ceremony and credential primitives |
| `obsidian-ssh` | OpenSSH Ed25519/RSA key generation, signing, and Unix-socket SSH agent framing |
| `obsidian-security` | Local weak/reused password checks and k-anonymity SHA-1 prefix breach lookup helpers |
| `obsidian-ffi` | UniFFI bindings consumed by the Android (`android/`) and Apple (`apple/`) apps |
| `obsidian-wasm` | WebAssembly bindings consumed by the MV3 browser extension (`extension/`) |

## Encrypted backups

`VaultStore::create_backup` writes one file that opens with the Recovery Key from when it was saved, or with a backup password if one was chosen. Once the Recovery Key is replaced, for example by a device revocation, backups saved before open only with the old key. On a synced account, every device refuses a Recovery-Key backup until the device that set the current Recovery Key has confirmed it was saved and that confirmation, signed by that device, has synced.

What a backup holds:

- every vault the person owns, with folders, tags, favourites and each item's history;
- items in the trash, which come back in the trash;
- for each attached file: its name, size, SHA-256 and file key, but not the file itself.

What a backup does not hold:

- shared and organisation vaults, and the person's membership in them;
- the contents of attached files, which stay on the server under the account that uploaded them. The file keys come back with the items, so a file the server still holds opens again; a file the server no longer has, or one held under another account, does not come back;
- items deleted forever before the backup was saved;
- shares, share links, organisations, emergency access, devices and account settings.

Deleting an item forever, or emptying the trash, does not remove it from backups saved earlier, including backups saved while it sat in the trash. Restoring such a backup brings the item back.

Restoring into a store that already has vaults merges and never removes or overwrites:

- the backup's personal vault goes into this store's personal vault, and its other vaults come back as separate vaults beside the ones here;
- an item already in the vault it is restored into, by ID or by identical contents, is kept as it is now and reported as already here, even when it was edited after the backup was saved. Only that vault is checked: an item moved to another vault after the backup comes back as a second copy in its old vault;
- everything else is added. Restoring the same backup twice adds nothing the second time;
- `preview_restore` lists the outcome for every item and writes nothing; `apply_restore` writes it only if the store has not changed since the preview.
- on a store that syncs with a server, `obsidian-sync`'s `Session::restore` first creates each missing vault through the same server call as a new vault, then writes all items in one transaction and syncs. A restored vault's ID is derived from the backup's vault ID under this account's restored-vault key, so other accounts cannot predict it and running the restore again finds the same vaults. That key is the User Key's `obsidian/v1/restored-vault` subkey. The first restore that creates a vault stores it in the account keyring, in the same transaction or server request as that vault, and later User Key rotations carry it, so a device that never ran the restore finds the same vaults after a rotation too. An account that never restored a vault keeps its keyring as it was. If it stops partway, the empty vaults it made stay, and restoring again fills them. Only the items are one transaction.
- through the FFI, the opened backup stays in memory until it is applied, cancelled or the store locks, so `recount_restore` counts again after a change without the Recovery Key. A wrong Recovery Key, a changed file, a cut-short file and a file with no Recovery Key slot give one result, `BackupUnopened`. `inspect_backup` still reports a password slot. A file the Recovery Key has opened whose format version this build does not read gives `BackupNewer`: update Obsidian. A failed local `apply_restore` returns that same error again for the ticket; `recount_restore` counts again and clears it. Opening does not run the failed apply a second time.
- through the FFI, `apply_restore` takes the same optional sync transport as `create_vault`. On a store that syncs with a server and with a transport, it runs `Session::restore`, so its result is counted again after the pull and can differ from the preview. `RestorePreview.adds_vaults_to_server` means the restore creates vaults on the server and needs that transport; without one it fails with `SyncRequired`. Like the local path, it refuses with `RestoreOutdated` if the store changed since the preview. If that restore fails, the opened backup stays, and `apply_restore` with the same ticket runs it again, after a `recount_restore` if the failed run changed the store. A rerun counts only its own work: vaults an earlier run created are not in `vaults_created`, and items it already wrote count as already here, not in `added`, so 0 added after a retry is not a failure.
- `recovery_kit_id` stays the same while the Recovery Key does, so it identifies the account: keep it out of file names, logs and telemetry.

## Test vectors and fuzzing

- **Deterministic test vectors (`spec/vectors/`):** canonical CBOR, key derivation, encryption, signing, membership, service-account, emergency-access, org-recovery, OTP, passkey, import, sync, and vault vectors.
- **Independent Python verifiers (`spec/tools/`):**
  - `python3 spec/tools/check_vectors.py` — independently checks vector structure, canonical CBOR, digests, and refusal cases.
  - `python3 spec/tools/check_signatures.py` — independently checks Ed25519 signatures over pinned signing inputs.
- **Fuzz targets (`core/fuzz/`):** checked with `cargo check --locked --manifest-path core/fuzz/Cargo.toml` and executed on schedule in Shipyard CI.

## Testing

```bash
cargo fmt --all --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked -p obsidian-keys
cargo check --locked --manifest-path core/fuzz/Cargo.toml
```

See [CONTRIBUTING.md](../CONTRIBUTING.md) and `.claude/skills/boat-and-remote-builds/SKILL.md` for repository build-environment rules.
