# Security policy

**Draft.** Dated 2026-12-02. Checked against the threat model, key hierarchy requirements and ADRs 0002 and 0003 by the engineering authority on 2026-12-02. It describes a design, not working software.

Obsidian is in Phase 1. The only code is the shared Rust core in `core/`, in development and not externally reviewed. Every protection described here is a requirement or a proposal, not an implemented control.

## Supported versions

| Version | Supported |
| --- | --- |
| None released | Not applicable |

## Reporting a vulnerability

Do not open a public issue.

Contact: `security@scala.gg` (confirmed by maintainers 2026-12-02).

Include:

- affected commit, document or version
- reproduction steps or proof of concept
- impact as you understand it

Do not send real passwords, keys, recovery kits or vault exports. Use made-up data.

Response times and disclosure process: Proposed, from the Scala Studios toolkit template, not yet adopted for Obsidian: acknowledgement within 3 working days, a status update at least every 7 days, coordinated disclosure once a fixed release is available.

## Scope

| In scope now | In scope once it exists |
| --- | --- |
| Design flaws in the proposed architecture and cryptography | Core, server, apps, browser extension, web vault, CLI, SSH agent |
| Repository configuration and committed content | Release artifacts, build and update chain |

Out of scope per the preliminary threat model: an attacker with root or kernel control of an unlocked device, hardware side channels beyond what platform keystores claim, coercion of the user. Third-party services and self-hosted instances run by others are for their operators.

## Zero-knowledge model (design, ADR 0002 and ADR 0003)

| Point | Intent |
| --- | --- |
| Server contents | Ciphertext, public keys, signed logs, account authentication records, metadata, and wrapped copies of the user key that open only with the password plus Secret Key, or with the Recovery Key. Never plaintext vault contents, secrets, unwrapped private keys or recovery material |
| Account password | Accepted by the owner on 2026-12-02: master password plus a 128-bit Secret Key through OPAQUE, so the server holds nothing it can test a password guess against. The rest of ADR 0002 is still Proposed |
| Unlock | On an enrolled device, local and offline: device keystore, a password slot kept only on that device, or the recovery kit. A new device signs in once with the password and Secret Key to fetch its wrapped key |
| Request authentication | Each request is signed by a per-device key; no long-lived bearer session tokens. The only bearer credential is a per-organization SCIM token, scoped to provisioning and stored hashed |
| Single sign-on | Proves identity only. It never unlocks a vault |
| Server trust | Untrusted for confidentiality and integrity of vault content. Clients verify signatures and hash chains and detect rollback and forks they can compare against pinned state |
| Cryptography | Reviewed libraries only; no custom primitives or protocols |

The server still learns metadata, including account identifier, IP addresses and timing, device count, vault and item counts, padded sizes, and who shares with whom.

## Known limits

| Limit | Meaning |
| --- | --- |
| Web vault code is served by the server | Whoever controls the server can send code that captures the password or decrypted vault in that session. Subresource Integrity, CSP and published hashes do not make it as trustworthy as signed native code. For that reason recovery setup, enrolling or approving other devices, emergency-access configuration and full plaintext export are planned for native apps, the extension and the CLI only |
| Revocation cannot erase copies | Revoking a user, share or device stops future access and sync. Removing a member rotates the vault key and re-encrypts existing items afterwards, but anything that member already decrypted or synced stays exposed |
| View-only cannot prevent copying | Plaintext is on the recipient's device. "View-only" and "hide password" are interface behaviour, not security controls |
| Client-enforced policies can be bypassed | Timeouts, export restrictions and similar rely on an unmodified client |
| Emergency access timing | The waiting period is server-enforced. A malicious server colluding with the contact can skip it |
| First contact | A person who skips safety-number verification is exposed to key substitution by a malicious server on first share |
| Rollback detection | Fork detection, not prevention. A device offline long enough cannot prove freshness |
| Lost secrets | Without a configured recovery path, nobody, including Scala Studios and the instance admin, can recover a vault |
| Stolen locked device | Where the platform has no usable keystore, the Secret Key and the device's password slot are both on disk, so the password can be guessed offline at Argon2id cost. After a password change, the old password still opens another device's local slot until that device next unlocks online |
| Secret Key rotation | Replacing the Secret Key does not replace the user key that protects the vault data. Anyone who already obtained the user key can still use it. Replacing it needs a full key rotation (`obsidian account rotate-keys`), which needs the Recovery Key |
| Windows recovery kits and exports | On Windows, the app data folder, the vault file and the Secret Key files get an access control list that grants only the current user. A recovery kit or export saved from the desktop app does not: access depends on the permissions inherited from the destination folder, so one saved in a shared folder can be readable by other users with access to that folder. An administrator of the device can still take ownership of any of these files |
| Browser extension save exclusions | The extension stores the site names you exclude from save prompts in its own IndexedDB database. It can read this list while the vault is locked. Anyone with access to that local browser data can see the excluded site names. |
| Clipboard history | Clearing the system clipboard only clears its current contents. Clipboard history tools and other apps can keep copies of anything you copied before it was cleared. |
| Compromised devices | Malware on an unlocked device is outside what a password manager can stop |
| No independent audit | No external security or cryptography review has been done. Astra code approved for reuse has not been externally reviewed either |

## License

No license has been chosen; the owner has deferred the decision.

## Further detail

The threat model, key hierarchy requirements and ADRs live in `docs/`, which is local and not published until a maintainer decides otherwise.
