# Security policy

**Draft.** Updated 2026-12-16 (pending engineering-authority re-verification of updates since the 2026-12-02 review).

Obsidian is in active pre-release development across `core/`, `server/`, `cli/`, `desktop/`, `extension/`, `android/`, `apple/`, and `web/share/`. Nothing is released, externally audited, or production ready yet.

Working with security researchers is essential to keeping users safe. If you find a potential vulnerability in Obsidian's code, protocol, cryptography, or repository configuration, please report it privately so we can investigate and fix it before public disclosure.

## Supported versions

| Version | Supported |
| --- | --- |
| None released | Pre-release development (`main` only) |

## Reporting a vulnerability

**Do not open a public GitHub issue, pull request, or discussion for a security vulnerability.**

Send reports to: **`security@scala.gg`**

Please include:

- Affected commit SHA, component, or document
- Reproduction steps or a minimal proof of concept
- Impact as you understand it

**Never send real passwords, Secret Keys, Recovery Keys, recovery kits, or real vault exports.** Use synthetic, obviously made-up data in every report and proof of concept.

## Disclosure policy and researcher guidelines

- Report potential issues as soon as possible after discovery.
- Give maintainers a reasonable window to investigate and resolve the issue before public or third-party disclosure.
- Make a good-faith effort to avoid privacy violations, data destruction, and service disruption. Test only against local builds, local test servers, or accounts and self-hosted instances you own or have explicit permission to test.

While researching, please refrain from:

- Denial-of-service or resource-exhaustion testing against shared or hosted services
- Spamming or automated credential stuffing
- Social engineering (including phishing) of Scala Studios maintainers, contributors, or users
- Physical attacks against personal devices, offices, or hosting infrastructure

Proposed response targets (from the Scala Studios toolkit template; not yet formally adopted for a released service): acknowledgement within 3 working days, status updates at least every 7 days, and coordinated disclosure once a fix is available.

### Questions for researchers

If you are close to reproducing an issue or want clarification on the key hierarchy, canonical CBOR wire formats, or test vectors in `spec/vectors/`, email `security@scala.gg` and ask.

## Scope

| In scope | Out of scope |
| --- | --- |
| Shared Rust core (`core/crates/`), cryptography wrappers, and key hierarchy (`spec/vectors/`) | An attacker with root or kernel control of an unlocked device |
| Sync server (`server/`), CLI (`cli/`), desktop (`desktop/`), browser extension (`extension/`), mobile (`android/`, `apple/`), and share viewer (`web/share/`) | Hardware side channels beyond what platform keystores claim |
| Repository configuration, CI/release workflows, and committed content | Coercion of the user |
| Design flaws in the documented architecture and protocol | Third-party services and self-hosted instances operated by others (report to their operators) |

## Zero-knowledge model (design, ADR 0002 and ADR 0003)

| Point | Intent |
| --- | --- |
| Server contents | Ciphertext, public keys, signed logs, account authentication records, metadata, and wrapped copies of the user key that open only with the password plus Secret Key, or with the Recovery Key. Never plaintext vault contents, secrets, unwrapped private keys, or recovery material |
| Account password | Master password plus a 128-bit Secret Key through OPAQUE, so the server holds nothing it can test an offline password guess against |
| Unlock | On an enrolled device, local and offline: device keystore, a password slot kept only on that device, or the recovery kit. A new device signs in once with the password and Secret Key to fetch its wrapped key |
| Request authentication | Each request is signed by a per-device key; no long-lived bearer session tokens. The only planned bearer credential is a per-organization SCIM token, scoped to provisioning and stored hashed |
| Single sign-on | Proves identity only. It never unlocks a vault |
| Server trust | Untrusted for confidentiality and integrity of vault content. Clients verify signatures and hash chains and detect rollback and forks they can compare against pinned state |
| Cryptography | Reviewed libraries only; no custom primitives or protocols |

The server still learns metadata, including account identifier, IP addresses and timing, device count, vault and item counts, padded sizes, and who shares with whom.

## Known limits

| Limit | Meaning |
| --- | --- |
| Web vault code is served by the server | Whoever controls the server can send code that captures the password or decrypted vault in that session. Subresource Integrity, CSP, and published hashes do not make it as trustworthy as signed native code. For that reason recovery setup, enrolling or approving other devices, emergency-access configuration, and full plaintext export are restricted to native apps, the extension, and the CLI |
| Revocation cannot erase copies | Revoking a user, share, or device stops future access and sync. Removing a member rotates the vault key and re-encrypts existing items afterwards, but anything that member already decrypted or synced stays exposed |
| View-only cannot prevent copying | Plaintext is on the recipient's device. "View-only" and "hide password" are interface behaviour, not security controls |
| Client-enforced policies can be bypassed | Timeouts, export restrictions, and similar rely on an unmodified client |
| Emergency access timing | The waiting period is server-enforced. A malicious server colluding with the contact can skip it |
| First contact | A person who skips safety-number verification is exposed to key substitution by a malicious server on first share |
| Rollback detection | Fork detection, not prevention. A device offline long enough cannot prove freshness |
| Lost secrets | Without a configured recovery path, nobody, including Scala Studios and the instance admin, can recover a vault |
| Stolen locked device | Where the platform has no usable keystore, the Secret Key and the device's password slot are both on disk, so the password can be guessed offline at Argon2id cost. After a password change, the old password still opens another device's local slot until that device next unlocks online |
| Secret Key rotation | Replacing the Secret Key does not replace the user key that protects the vault data. Anyone who already obtained the user key can still use it. Replacing it needs a full key rotation (`obsidian account rotate-keys`), which needs the Recovery Key |
| Windows recovery kits and exports | On Windows, the app data folder, the vault file, and the Secret Key files get an access control list that grants only the current user. A recovery kit or export saved from the desktop app does not: access depends on the permissions inherited from the destination folder, so one saved in a shared folder can be readable by other users with access to that folder. An administrator of the device can still take ownership of any of these files |
| Browser extension save exclusions | The extension stores the site names you exclude from save prompts in its own IndexedDB database. It can read this list while the vault is locked. Anyone with access to that local browser data can see the excluded site names |
| Clipboard history | Clearing the system clipboard only clears its current contents. Clipboard history tools and other apps can keep copies of anything you copied before it was cleared |
| Email aliases | The server stores alias addresses and released-address tombstones. This version does not receive or forward mail. When forwarding is added, the alias service will see message contents while a message is in transit. That is a deliberate exception to vault zero-knowledge. Message bodies are not stored at rest |
| Compromised devices | Malware on an unlocked device is outside what a password manager can stop |
| No independent audit | No external security or cryptography audit has been performed. Astra code approved for reuse has not been externally audited either |

## License

Licensed under the [GNU General Public License, version 3](LICENSE) (`GPL-3.0-only`).

## Further detail

The full threat model, key hierarchy specification, and Architecture Decision Records live in `docs/`, which is local and gitignored until a maintainer decides to publish it.
