# Obsidian CLI (`obsidian`)

Command-line interface for local Obsidian vaults, secret injection, encrypted import/export, breach and password-hygiene checks, and sync with `obsidian-server`.

## Building from source

Requires the pinned Rust toolchain in [`rust-toolchain.toml`](../rust-toolchain.toml).

```bash
cargo build --locked -p obsidian-cli
cargo test --locked -p obsidian-cli
```

## Global options

| Flag | Meaning |
| --- | --- |
| `--json` | Emit structured JSON instead of human-readable text |
| `--password-stdin` | Read the account password from the first line of stdin |

Commands that copy a secret to the clipboard schedule an automatic clipboard clear. Note that OS clipboard-history managers can still retain earlier copies (see [SECURITY.md](../SECURITY.md)).

## Command overview

### Local vault and session

| Command | Purpose |
| --- | --- |
| `obsidian init [--kit-file <FILE>]` | Create the account, local vault store, and recovery kit (readable only by you on Unix when written to a file) |
| `obsidian unlock [--timeout <SECS>]` | Start the background session agent (default idle timeout: 900 seconds) |
| `obsidian lock` | Stop the background session agent |
| `obsidian status` | Show where this device stores the Secret Key |

### Vaults and items

| Command | Purpose |
| --- | --- |
| `obsidian vault create <NAME>` / `list` / `delete <VAULT> [--trash]` | Create, list, or delete vaults (items move to the personal vault or trash on delete) |
| `obsidian item add [--vault <V>] [--kind <KIND>] ...` | Add an item (`--title`, `--username`, `--url`, `--tag`, `--password`, `--totp`, `--note`, `--field NAME[:TYPE][=VALUE]`, `--env-file <FILE>`) |
| `obsidian item get <ITEM> [--reveal] [--copy <FIELD>]` | Read an item, optionally revealing hidden fields or copying one field |
| `obsidian item edit <ITEM> ...` | Edit fields on an existing item |
| `obsidian item list [--vault <V>] [--trash]` | List active or trashed items |
| `obsidian item rm <ITEM> [--forever]` | Move an item to the trash, or permanently delete a trashed item |
| `obsidian item restore <ITEM> [--version <N>]` | Restore a trashed item or a prior history entry |
| `obsidian item history <ITEM>` | Show item revision history |
| `obsidian item attach` / `attachments` / `download` / `detach` | Encrypt, list, download, or delete file attachments (requires a linked server) |
| `obsidian search <QUERY>` | Search titles, usernames, URLs, and tags |
| `obsidian totp <ITEM> [--copy \| --qr]` | Print, copy, or render a terminal setup QR code for an item's one-time code |

### Secret references and environment injection

Obsidian secret references use the URI format:

```text
obsidian://<vault>/<item>/<field>
```

| Command | Purpose |
| --- | --- |
| `obsidian read <REF> [--reveal]` | Print a single field for pipes or command substitution (`--reveal` overrides terminal hiding) |
| `obsidian run [--env-file <FILE>] -- <COMMAND...>` | Execute a command with `obsidian://...` values in the environment or `.env` file resolved; refuses dangerous loader variables such as `PATH`, `LD_*`, and `NODE_OPTIONS` in `--env-file` |

### Generators, security checks, and migration

| Command | Purpose |
| --- | --- |
| `obsidian generate [--copy] password \| passphrase \| username` | Generate random passwords, EFF-wordlist passphrases, or usernames |
| `obsidian security report` | Report weak and reused passwords locally (nothing leaves the device) |
| `obsidian security breaches --check [--source <URL>]` | Check passwords using k-anonymity 5-char SHA-1 prefixes (explicit opt-in; preserves partial findings if a lookup fails mid-run) |
| `obsidian security dismiss <ITEM> <CHECK>` / `show <ITEM> <CHECK>` | Dismiss or restore a `weak`, `reused`, or `breached` finding until the password changes |
| `obsidian import <FILE> [--format auto\|bitwarden\|proton\|1password\|keepass\|lastpass\|dashlane\|browser\|apple\|csv\|obsidian] [--vault <V>] [--dry-run] [--allow-duplicates]` | Import items from supported password-manager exports or Obsidian backups |
| `obsidian export --out <FILE> [--vault <V>]` | Write vaults to a password-encrypted Obsidian export file (readable only by you on Unix) |
| `obsidian backup create --out <FILE>` | Write your own vaults, trash included, to an encrypted backup that opens with the Recovery Key alone (readable only by you on Unix). Not in it: shared vaults and files attached to items |
| `obsidian backup restore <FILE>` | Add a backup's items to this account with the Recovery Key of the account that wrote it. Shares, organizations and emergency access do not come back. Restored items can list attached files that are not in the backup. Refused on a vault linked to a server |

### Account, server sync, devices, and sharing

| Command | Purpose |
| --- | --- |
| `obsidian account change-password` | Set a new account password |
| `obsidian account rotate-secret-key [--kit-file <FILE>]` | Replace the Secret Key and issue a new recovery kit (does not rotate the user key) |
| `obsidian account rotate-keys` | Rotate account keys across devices (requires the Recovery Key). When it finishes a change whose answer was lost, it says if the Recovery Key was replaced too and how to get a new one (`recovery_key_replaced` with `--json`). Also hands every organization you own over to the new keys; see `server org hand-over` |
| `obsidian account recovery-kit [--kit-file <FILE>] [--confirm]` | Display or confirm the recovery kit |
| `obsidian account replace-recovery-key [--kit-file <FILE>]` | Replace the Recovery Key and generate a new kit |
| `obsidian account delete [--status \| --cancel]` | Ask the linked server to delete the account and its data after 7 days (asks for the password once, reuses it for a fresh log in to the server, and asks for a typed confirmation), show whether a deletion is scheduled, or stop it from any signed-in device |
| `obsidian server signup <URL> [--email <ADDR>] [--all-devices-updated]` | Register the account on a sync server and upload vaults. After a restore added vaults, it needs `--all-devices-updated`, because Obsidian 1.0.0 cannot sign in to such an account |
| `obsidian server signin <URL> --account <ID> [--kit-file <FILE>]` | Sign in to an existing account on a new device |
| `obsidian server status` | Show linked server details and per-vault sync state |
| `obsidian server info [<URL>]` | Show public capabilities, signup mode, and breach-check policy of a server |
| `obsidian server maintenance [<URL>]` | Show whether a server is in maintenance mode and its banner |
| `obsidian server recover <URL> --account <ID> [--kit-file <FILE>]` | Start or complete password recovery with the Recovery Key after the 7-day hold |
| `obsidian server email [<ADDR> \| --clear]` | Set or clear the unverified recovery-notice email address |
| `obsidian server recovery [--cancel]` | Show or cancel account recoveries on hold |
| `obsidian server org audit-export <ORG_HEX> [--after <SEQ>] [--limit <COUNT>]` | Export signed-request organization audit metadata as JSON Lines |
| `obsidian server org audit-report <ORG_HEX> [--after <SEQ>] [--limit <COUNT>]` | Download the chain-verified organization audit report as JSON Lines |
| `obsidian server org hand-over [<ORG_HEX>] [--recovery-key <HEX> \| --new-recovery-key <FILE> \| --no-recovery-key] [--policy <HEX>]` | Hand the organizations you own over to your current account keys. Every command that replaces the account keys starts this by itself; run it on the same device when it did not finish. With `--json` those commands list each organization under `organizations`; `null` means the server could not be asked, and `failed` with an `error` means that organization could not be checked or handed over. That never stops the key change; this device keeps the replaced keys and you run this again later. An organization this device was made to forget is `failed` too, until you run `confirm-owner` for it. An organization with a published recovery key is handed over only after you choose: `--recovery-key` with its fingerprint keeps it, `--new-recovery-key` with the file of another public recovery key replaces it, `--no-recovery-key` removes it. No command creates such a file yet. When the policy changed since this device last handed the organization over, and the first time a device does so, the rules are shown and `--policy` with their hash confirms them. Until you answer, nothing new is signed. A handover this device already signed but could not deliver is sent again unchanged without asking, so its recovery key can only be changed with the next key change; when it no longer fits what the server shows, you are asked again. If a handover replaces or removes a recovery key you did not make, tell the members who enrolled for it to replace their account keys, because its maker may be able to open their accounts. A handover ends every active recovery enrolment, so members have to enrol again. This device keeps your replaced keys for as long as an organization needs them, or until the server could list your organizations and show each one. For an organization this device never checked before the key change, that relies on the server: one that answers with an empty list or a forged organization can cost you the old key, and without it no handover is possible, only `server org restart-owner`. Checking the organization once with `obsidian server org recovery status` prevents this; another device you own the organization on keeps them until it checks the organization again. For an owner, replacing the keys or running this saves the organization in the vault file, and version 1.1.0 or older can no longer open that file afterwards. The same is true for any account that replaces its keys while its server cannot list or show its organizations |
| `obsidian server org restart-owner <ORG_HEX> [--policy <HEX>]` | For an owner who has lost the old account keys on every device: start the organization's owner again with your current keys. It is refused while this device still holds the old keys, and it cannot see whether another device of yours does, so check those first and run `server org hand-over` there. The first run changes nothing and shows the replaced fingerprint, your new one, the policy rules and the recovery key; `--policy` with the shown hash confirms the rules and restarts. The name, groups, vaults and rules stay. The recovery key and every recovery enrolment end, and that recovery key is not accepted again. The server keeps the account keys members sealed for it, so if you did not make that key, or it was lost or stolen together with your old account keys, tell the members who enrolled for it to run `account rotate-keys`. A restart this device signed but could not deliver is sent again unchanged. Running it again afterwards repeats your fingerprint and that members have to confirm. It cannot be undone. Until a member has run `confirm-owner`, their device accepts neither the policy nor a recovery key of the organization. Only `confirm-owner` and `recovery status` check this on a member's device; groups and vaults shared with them are not held back. An older server refuses it and changes nothing |
| `obsidian server org confirm-owner <ORG_HEX> [--owner-fingerprint <HEX> --policy <HEX>]` | For a member, after the owner restarted with new keys, and for anybody after `server org forget`. Without the options it shows the fingerprint this device trusted, the one the server shows now and the policy rules, and confirms no restart. Ask the owner for their fingerprint in person or by call, then pass what they told you, with the hash of the rules you accept. The old keys, a wrong fingerprint, every other line of keys and the hash of another policy are refused, and after the confirmation this device never goes back to the old keys. This checks the owner's keys, the policy and the recovery key; it does not hold back vaults shared with you. The policy version can only rise. Your recovery enrolments in the organization end. With `--json`, `state` is `confirmed`, `not-compared`, `owner-restarted`, `owner-forgotten` or `policy-not-confirmed` |
| `obsidian server org forget <ORG_HEX> [--state <HEX>]` | Last resort for a device that saved a false state of one organization and therefore refuses the real one. It never contacts the server. The first run changes nothing and shows the saved owner's fingerprint, policy version and recovery key version; `--state` with the shown hash forgets exactly that state, and a state that changed since is shown again. Do it only when the owner told you in person or by call that the saved state is not the real one: a refusal can also mean that the server is attacking you. What you give up is that this device notices an older owner, policy or recovery key than the saved ones. Afterwards, also after a restart, it accepts nothing from the organization until you run `confirm-owner` with the owner's newest fingerprint and the hash of the rules; an older fingerprint is refused. `confirm-owner` shows the policy and recovery key versions from before beside the ones the server shows, so ask the owner which ones are right. It accepts the recovery key the server shows at that moment, prints its fingerprint, and warns when it is missing, older, or another one with the same version than before (`recovery_key_change` with `--json`: `missing`, `older` or `another`). A newer version is not warned about, also when it is another key. An owner's own device asks too and shows your own fingerprint; if you replaced those keys since, it tells you to run `hand-over` next (`hand_over_due` with `--json`); when the old keys are lost, `restart-owner` goes on from there. Your vaults and your account keys stay, and so do replaced owner keys an organization may still need. A handover or restart this device already signed stays saved too and is sent only after you confirm the rules again. Other devices are not changed. Version 1.1.0 or older cannot open the vault file, and a build from before this command refuses every organization command and key change until the owner is confirmed. With `--json`, `state` is `confirm` or `forgotten`, and the other commands answer `owner-forgotten` until the owner is confirmed |
| `obsidian server org recovery status <ORG_HEX> [--owner-fingerprint <HEX>]` | Check the organization's recovery key and policy against the owner's signature and list your own recovery enrolments. The first check on a device needs the owner's fingerprint; later checks refuse an older key or policy. A key the owner has not signed is shown as not verified. When the owner replaced their account keys, it shows the change once with the fingerprint before it, and shows the new keys as not compared until you pass the new fingerprint. When the owner restarted without the old keys, it refuses the policy and the recovery key of the organization and points to `server org confirm-owner`. The first check is saved in the vault file, and version 1.1.0 or older can no longer open that file afterwards |
| `obsidian server org recovery revoke <ORG_HEX>` | Withdraw every recovery enrolment you made in the organization, also after you left it. Fails and names what is left when an enrolment was signed with account keys you have since replaced. The server keeps its sealed copy of the account key, and copies others made stay too; `obsidian account rotate-keys` replaces the keys |
| `obsidian sync` | Pull and push encrypted changes with the linked server (holds uploads and displays the banner during server maintenance). If the server accepted a key change but its answer was lost, commands that use the server name the command that finishes it |
| `obsidian device list \| add <URL> \| approve <REQ> [--code <CODE>] \| revoke <DEVICE> \| rename <DEVICE> <NAME> \| dismiss-warning` | Manage enrolled devices and device pairing. A device names itself after this computer when the account is new or already has device names, and never changes a name you chose. `rename` names an active device at once; from then on, devices on Obsidian 1.0.0 must be updated to keep syncing. If the account password was changed on another device meanwhile, `revoke` still removes the device but fails with `password_changed_elsewhere`: run it again on the device with the new password, or new devices may be unable to sign in. `password_outdated` means the password was changed on another device and nothing was removed: run it there. `recovery_key_replaced_elsewhere` means the device was removed, but another device replaced the account keys after that and has the new Recovery Key: if that was not you, run `obsidian account replace-recovery-key`. When a command that replaces the account keys finds that the sign-in data on the server does not fit the account, somebody may have replaced it: those commands, `device list` and `sync` then warn until you run `dismiss-warning`. Check the list and revoke every device you do not know or no longer have; nothing is revoked for you except the device the wrong data named, which the new keys always leave out. For a linked vault `device list` asks the server which devices it has seen sync. The other active devices then show `sync recorded by server` or `no sync recorded by server`; `synced` is `true` or `false` with `--json`. No record does not prove that a device never finished signing in: run `obsidian sync` on it and list again. `sync unknown` and `null` mean that the server cannot tell or did not answer: for a device added before the server kept these records, for the entry for the sign-in data itself (`joined by password-credential`), with an older server or without a connection. A device that joined the way sign-in data does and is not in use is named as a hint, not as proof, and has `suspicious` set in `device list --json`; the other commands list it under `sign_in_replaced.devices`. A device the wrong data named that is removed now is under `sign_in_replaced.removed`: if you still have it, sign in on it again. `sign_in_replaced` is `null` without a warning. Version 1.1.0 or older cannot open the vault file while the warning stands |
| `obsidian share item <ITEM>` / `text` / `list` / `revoke <ID>` | Create, list, or revoke time- and view-limited share links (optional passcode, 1h to 30d) |
| `obsidian service-account identity [--out <FILE>]` | Write this account's signed public identity, to exchange with the other side of a grant |
| `obsidian service-account create --service-identity <FILE> --vault <V>:view\|edit [--expires <TIME>]` | Grant a service account signed up on the same server access to named vaults and seal their keys to it |
| `obsidian service-account read <TOKEN> <REF> --issuer-identity <FILE> --issuer-fingerprint <HEX> [--new-pin <FILE>\|--pin <FILE>] [--reveal]` | Run as the service account: print one value from a granted vault, a field or a whole env-file item (`--reveal` overrides terminal hiding). Pass the password on stdin with `--password-stdin`, never as an argument. On a runner that keeps its disk, use `--new-pin` for the first read and `--pin` after it: a read then refuses a grant, member list or vault older than the last one it saw. A failed read leaves the pin as it was |
| `obsidian service-account write <TOKEN> <REF> --issuer-identity <FILE> --issuer-fingerprint <HEX> [--new-pin <FILE>\|--pin <FILE>]` | Run as the service account with an `edit` grant: change one existing field of an item. The new value comes from stdin after the password (`--password-stdin`), never from an argument. The server keeps it encrypted until one of the owner's devices (app or CLI, not the web vault) syncs, checks the grant and stores it; the old value stays in the item history. If the owner changed the same field after the write was made, their value stays and the written one goes to the history. At most 16 changes per grant can wait. The server needs a release newer than 1.1.0, and so does the device |
| `obsidian service-account revoke <TOKEN> [--keep <TOKEN>]... [--end-other-grants]` | Stop later server reads with this grant, remove the service account from its vaults and replace the account keys (asks for the Recovery Key). If a step fails, run it again with the same options to finish. Name each other grant you still trust with `--keep`: it is renewed for the new keys and its runner keeps the issuer fingerprint it has, but needs an Obsidian release newer than 1.1.0 (an older one refuses to read). The list of live grants comes from the server, so never keep one you revoked before. A grant you do not keep stops working, so with one left over the command stops after the first step unless `--end-other-grants` is given. Emergency grants always end. It does not erase values the service account already read. An expired grant only stops server reads; revoke it to replace the keys |
| `obsidian emergency copy <GRANT> <VAULT> --into <V> [--again]` | Copy the items of a released emergency vault into one of your own vaults (refuses a release this device already copied unless `--again` is given) |

In GitHub Actions, use the [service-account action](../.github/actions/service-account/README.md) to read granted values.

### SSH keys and local agent

| Command | Purpose |
| --- | --- |
| `obsidian ssh generate --title <TITLE> [--type ed25519\|rsa\|rsa3072\|rsa4096] [--vault <V>]` | Generate an SSH keypair and store it in a vault |
| `obsidian ssh import <FILE> [--title <TITLE>] [--vault <V>]` | Import an existing OpenSSH private key into a vault (prompts for its passphrase when encrypted; never prints private key material) |
| `obsidian ssh list [--vault <V>]` | List active SSH keys with type and SHA-256 fingerprint |
| `obsidian ssh show <ITEM> [--public] [--fingerprint]` | Show metadata, OpenSSH public key, or SHA-256 fingerprint (never prints private key material) |
| `obsidian ssh git-config <ITEM> [--email <ADDR>]` | Print Git SSH commit-signing configuration and an `allowed_signers` entry |
| `obsidian ssh agent [--socket <PATH>] [--vault <V>] [--timeout <SECS>]` | Serve active vault SSH keys over a same-UID Unix domain socket (`0700` dir, `0600` socket, `SO_PEERCRED` peer check; drops vault store before serving and cleans up the socket inode on exit) |

## Limitations in this version

- Windows CLI and `obsidian run` behavior are still under review (`#434`).
- `obsidian ssh agent` is currently Unix-only (`#49`); per-use approval prompts live in the desktop app (`#257`).
- Nothing is released, externally audited, or production ready yet.
