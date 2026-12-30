use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};

use clap::{Args, Parser, Subcommand, ValueEnum};
use obsidian_generator::{PassphraseOptions, PasswordOptions, UsernameOptions};
use obsidian_keys::{MAX_WAITING_PERIOD_SECS, MIN_WAITING_PERIOD_SECS};
use obsidian_model::FieldKind;
use obsidian_sync::link::{MAX_LINK_LIFETIME_SECS, MAX_LINK_VIEWS, MIN_LINK_LIFETIME_SECS};
use obsidian_sync::service_account::MAX_SERVICE_GRANT_LIFETIME_SECS;

use crate::error::CliError;

#[derive(Parser)]
#[command(name = "obsidian", version = crate::VERSION, about = "Obsidian local vault")]
pub struct Cli {
    #[arg(long, global = true, help = "Print JSON instead of text")]
    pub json: bool,
    #[arg(
        long,
        global = true,
        help = "Read the account password from the first line of stdin"
    )]
    pub password_stdin: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    #[command(about = "Create the account, the store and the recovery kit")]
    Init {
        #[arg(
            long,
            help = "Write the recovery kit to this new file (on Unix, readable only by you)"
        )]
        kit_file: Option<std::path::PathBuf>,
    },
    #[command(about = "Keep the vault unlocked in a background agent")]
    Unlock {
        #[arg(
            long,
            default_value_t = 900,
            help = "Lock after this many idle seconds"
        )]
        timeout: u64,
    },
    #[command(about = "Stop the background agent")]
    Lock,
    #[command(about = "Show where this device keeps the Secret Key")]
    Status,
    #[command(subcommand, about = "Change the account password or Secret Key")]
    Account(AccountCommand),
    #[command(subcommand, about = "Link this vault to a server or sign in from one")]
    Server(ServerCommand),
    #[command(subcommand, about = "List, add, approve and revoke devices")]
    Device(DeviceCommand),
    #[command(about = "Pull and push changes with the linked server")]
    Sync,
    #[command(subcommand, about = "Create, list and delete vaults")]
    Vault(VaultCommand),
    #[command(subcommand, about = "Add, read, change and delete items")]
    Item(ItemCommand),
    #[command(
        subcommand,
        about = "Share one item or text through a link; opening it needs no account"
    )]
    Share(ShareCommand),
    #[command(
        subcommand,
        about = "Create, inspect and revoke scoped service-account grants"
    )]
    ServiceAccount(ServiceAccountCommand),
    #[command(
        subcommand,
        about = "Create, request, deny or revoke emergency access grants"
    )]
    Emergency(EmergencyCommand),
    #[command(about = "Search titles, usernames, URLs and tags")]
    Search { query: String },
    #[command(
        about = "Import items from a Bitwarden, Proton Pass, 1Password, KeePass, LastPass, Dashlane, browser, Apple Passwords, CSV or Obsidian export"
    )]
    Import(ImportArgs),
    #[command(about = "Write the vaults to a password-encrypted Obsidian export file")]
    Export {
        #[arg(
            long,
            help = "Write the export to this new file (on Unix, readable only by you)"
        )]
        out: PathBuf,
        #[arg(long = "vault", help = "Export only this vault; repeat for more")]
        vaults: Vec<String>,
    },
    #[command(
        subcommand,
        about = "Write or restore an encrypted backup that opens with the Recovery Key alone"
    )]
    Backup(BackupCommand),
    #[command(about = "Show the current one-time code of an item")]
    Totp {
        item: String,
        #[arg(long, help = "Copy the code to the clipboard")]
        copy: bool,
        #[arg(
            long,
            conflicts_with = "copy",
            help = "Show the reusable setup QR code on the terminal, to move the code to another authenticator"
        )]
        qr: bool,
    },
    #[command(about = "Generate a password, passphrase or username")]
    Generate {
        #[arg(long, global = true, help = "Copy the result to the clipboard")]
        copy: bool,
        #[command(subcommand)]
        kind: GenerateCommand,
    },
    #[command(subcommand, about = "Find weak, reused and breached passwords")]
    Security(SecurityCommand),
    #[command(subcommand, about = "Generate, inspect and configure SSH keys")]
    Ssh(SshCommand),
    #[command(about = "Print one field of an item, for a pipe or a command substitution")]
    Read {
        #[arg(help = "A secret reference, obsidian://<vault>/<item>/<field>")]
        reference: String,
        #[arg(long, help = "Print the value even when it would land on the terminal")]
        reveal: bool,
    },
    #[command(
        about = "Run a command with the secret references in its environment resolved to values"
    )]
    Run(RunArgs),
    #[command(name = "__resolve", hide = true)]
    Resolve {
        references: Vec<String>,
        #[arg(long)]
        reveal: bool,
    },
    #[command(name = "__agent", hide = true)]
    Agent {
        #[arg(long)]
        timeout: u64,
    },
    #[command(name = "__clear-clipboard", hide = true)]
    ClearClipboard {
        #[arg(long)]
        after: u64,
    },
}

#[derive(Args)]
pub struct GrantedValue {
    #[arg(help = "Service-account grant token ID in lowercase hex")]
    pub token: String,
    #[arg(help = "A secret reference, obsidian://<vault>/<item>[/<field>]")]
    pub reference: String,
    #[arg(
        long,
        value_name = "FILE",
        help = "Pinned signed public identity file of the grant issuer"
    )]
    pub issuer_identity: PathBuf,
    #[arg(
        long,
        value_name = "HEX",
        help = "Expected 64-character lowercase hex fingerprint of the issuer identity"
    )]
    pub issuer_fingerprint: String,
    #[arg(
        long,
        value_name = "FILE",
        conflicts_with = "new_pin",
        help = "Refuse server data older than the last read with this pin, then update the pin"
    )]
    pub pin: Option<PathBuf>,
    #[arg(
        long,
        value_name = "FILE",
        help = "Create a pin from this read, for later reads with --pin"
    )]
    pub new_pin: Option<PathBuf>,
}

#[derive(Args)]
pub struct RunArgs {
    #[arg(
        long,
        value_name = "FILE",
        help = "Also read NAME=VALUE entries from this file; a quoted value may span lines, and a CRLF inside it is read as LF; they win over the environment, and a name that chooses or injects code (PATH, LD_*, NODE_OPTIONS and more) is refused; that list is not exhaustive, so the file still has to be trusted"
    )]
    pub env_file: Option<PathBuf>,
    #[arg(
        long = "item",
        value_name = "REFERENCE",
        help = "Also inject every key of a whole env-file item, under the same rules as --env-file, whose refused-name list is not exhaustive; its own values are taken literally"
    )]
    pub items: Vec<String>,
    #[arg(
        last = true,
        required = true,
        value_name = "COMMAND",
        help = "The command to run, after --"
    )]
    pub command: Vec<String>,
}

#[derive(Args)]
pub struct ImportArgs {
    pub file: PathBuf,
    #[arg(long, value_enum, default_value_t = SourceFormat::Auto)]
    pub format: SourceFormat,
    #[arg(
        long,
        help = "Put every item in this vault instead of the vaults named in the file"
    )]
    pub vault: Option<String>,
    #[arg(long, help = "Show what would be imported and change nothing")]
    pub dry_run: bool,
    #[arg(long, help = "Also import items that match an item already in a vault")]
    pub allow_duplicates: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SourceFormat {
    Auto,
    Bitwarden,
    Proton,
    #[value(name = "1password")]
    OnePassword,
    Keepass,
    Lastpass,
    Dashlane,
    Browser,
    Apple,
    Csv,
    Obsidian,
}

#[derive(Subcommand)]
pub enum GenerateCommand {
    #[command(about = "A random password from the selected character classes")]
    Password {
        #[arg(long, default_value_t = PasswordOptions::default().length)]
        length: usize,
        #[arg(long)]
        no_lowercase: bool,
        #[arg(long)]
        no_uppercase: bool,
        #[arg(long)]
        no_digits: bool,
        #[arg(long)]
        no_symbols: bool,
        #[arg(long, help = "Leave out characters that look alike, such as 0 and O")]
        exclude_ambiguous: bool,
        #[arg(
            long,
            default_value = "",
            hide_default_value = true,
            help = "Leave out these characters"
        )]
        exclude: String,
        #[arg(long, help = "Do not require one character from each selected class")]
        any_class: bool,
    },
    #[command(about = "Random words from the EFF long wordlist")]
    Passphrase {
        #[arg(long, default_value_t = PassphraseOptions::default().words)]
        words: usize,
        #[arg(long, default_value_t = PassphraseOptions::default().separator)]
        separator: String,
        #[arg(long)]
        capitalize: bool,
        #[arg(long, help = "Add a digit to one of the words")]
        include_digit: bool,
    },
    #[command(about = "Random words followed by digits")]
    Username {
        #[arg(long, default_value_t = UsernameOptions::default().words)]
        words: usize,
        #[arg(long)]
        capitalize: bool,
        #[arg(long, default_value_t = UsernameOptions::default().digits)]
        digits: usize,
    },
}

#[derive(Subcommand)]
pub enum SecurityCommand {
    #[command(about = "List weak and reused passwords; nothing leaves this device")]
    Report,
    #[command(about = "Check passwords against a list of leaked passwords")]
    Breaches {
        #[arg(
            long,
            help = "Send the first 5 characters of each password's SHA-1 hash to the breach source"
        )]
        check: bool,
        #[arg(
            long,
            help = "Breach range source or mirror [default: https://api.pwnedpasswords.com]"
        )]
        source: Option<String>,
    },
    #[command(about = "Hide one finding on one item until that item's password changes")]
    Dismiss {
        #[arg(help = "Item id or title")]
        item: String,
        #[arg(value_enum, help = "Which finding to hide")]
        check: CheckName,
    },
    #[command(about = "Show a dismissed finding again")]
    Show {
        #[arg(help = "Item id or title")]
        item: String,
        #[arg(value_enum, help = "Which finding to show again")]
        check: CheckName,
    },
}

#[derive(Clone, Copy, ValueEnum)]
pub enum CheckName {
    Breached,
    Reused,
    Weak,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SshKeyType {
    Ed25519,
    Rsa,
    #[value(name = "rsa3072", alias = "rsa-3072")]
    Rsa3072,
    #[value(name = "rsa4096", alias = "rsa-4096")]
    Rsa4096,
}

#[derive(Subcommand)]
pub enum SshCommand {
    #[command(about = "Generate an SSH key and store it in a vault")]
    Generate {
        #[arg(long, help = "Name for the SSH key item")]
        title: String,
        #[arg(
            long = "type",
            value_name = "TYPE",
            value_enum,
            default_value_t = SshKeyType::Ed25519,
            help = "Key type to generate (ed25519, rsa, rsa3072 or rsa4096)"
        )]
        key_type: SshKeyType,
        #[arg(
            long,
            help = "Store the key in this vault instead of the personal vault"
        )]
        vault: Option<String>,
    },
    #[command(about = "Import an existing OpenSSH private key into a vault")]
    Import {
        #[arg(value_name = "FILE", help = "Path to the OpenSSH private key file")]
        file: PathBuf,
        #[arg(
            long,
            help = "Name for the SSH key item [default: key comment or filename]"
        )]
        title: Option<String>,
        #[arg(
            long,
            help = "Store the key in this vault instead of the personal vault"
        )]
        vault: Option<String>,
    },
    #[command(about = "List SSH keys in your vaults")]
    List {
        #[arg(long, help = "List keys in this vault only")]
        vault: Option<String>,
    },
    #[command(about = "Show an SSH key's metadata, public key and SHA-256 fingerprint")]
    Show {
        #[arg(help = "Item id or title")]
        item: String,
        #[arg(long, help = "Print the OpenSSH public key")]
        public: bool,
        #[arg(long, help = "Print the SHA-256 fingerprint")]
        fingerprint: bool,
    },
    #[command(about = "Print Git SSH signing config and an allowed_signers entry")]
    GitConfig {
        #[arg(help = "Item id or title")]
        item: String,
        #[arg(long, help = "Email address for the allowed_signers entry")]
        email: Option<String>,
    },
    #[command(about = "Run a local SSH agent serving keys from your vaults")]
    Agent {
        #[arg(
            long,
            value_name = "PATH",
            help = "Unix socket path to listen on [default: runtime directory ssh-agent.sock]"
        )]
        socket: Option<std::path::PathBuf>,
        #[arg(long, help = "Serve keys from this vault only")]
        vault: Option<String>,
        #[arg(
            long,
            value_name = "SECONDS",
            help = "Stop the agent after this many seconds"
        )]
        timeout: Option<u64>,
    },
}

#[derive(Subcommand)]
pub enum AccountCommand {
    #[command(about = "Set a new account password")]
    ChangePassword,
    #[command(
        about = "Replace the Secret Key and print a new recovery kit; the key that protects the vault data stays the same, so use rotate-keys if it may have leaked"
    )]
    RotateSecretKey {
        #[arg(
            long,
            help = "Write the recovery kit to this new file (on Unix, readable only by you); if it cannot be written after the key is replaced, the kit is shown on the terminal instead, never on redirected output"
        )]
        kit_file: Option<std::path::PathBuf>,
    },
    #[command(about = "Replace the account keys on every device; needs the Recovery Key")]
    RotateKeys,
    #[command(about = "Show the recovery kit again until it is confirmed")]
    RecoveryKit {
        #[arg(
            long,
            help = "Write the recovery kit to this new file (on Unix, readable only by you)"
        )]
        kit_file: Option<std::path::PathBuf>,
        #[arg(long, help = "Type the Recovery Key back to confirm the kit is saved")]
        confirm: bool,
    },
    #[command(about = "Replace the Recovery Key on every device and print a new kit")]
    ReplaceRecoveryKey {
        #[arg(
            long,
            help = "Write the recovery kit to this new file (on Unix, readable only by you); if it cannot be written after the key is replaced, the kit is shown on the terminal instead, never on redirected output"
        )]
        kit_file: Option<std::path::PathBuf>,
    },
    #[command(
        about = "Delete the account and its data from the linked server after 7 days; any signed-in device can stop it until then"
    )]
    Delete {
        #[arg(
            long,
            conflicts_with = "cancel",
            help = "Show whether a deletion is scheduled"
        )]
        status: bool,
        #[arg(long, help = "Stop a scheduled deletion and keep the account")]
        cancel: bool,
    },
}

#[derive(Subcommand)]
pub enum BackupCommand {
    #[command(
        about = "Write your own vaults, trash included, to a backup that opens with the Recovery Key alone. Not in it: shared vaults and files attached to items"
    )]
    Create {
        #[arg(
            long,
            help = "Write the backup to this new file (on Unix, readable only by you)"
        )]
        out: PathBuf,
    },
    #[command(
        about = "Add the items of a backup to this account with the Recovery Key of the account that wrote it; shares, organizations and emergency access do not come back"
    )]
    Restore { file: PathBuf },
}

#[derive(Subcommand)]
pub enum DeviceCommand {
    #[command(about = "List the devices enrolled on this account")]
    List,
    #[command(about = "Set up this computer by approving it from an enrolled device")]
    Add { url: String },
    #[command(about = "Approve a new device with its pairing request and verification code")]
    Approve {
        request: String,
        #[arg(long, help = "The verification code the new device shows")]
        code: Option<String>,
    },
    #[command(about = "Revoke a device and replace the account keys and the Recovery Key")]
    Revoke { device: String },
    #[command(
        about = "Name a device; devices on Obsidian 1.0.0 must be updated to keep syncing after this"
    )]
    Rename { device: String, name: String },
    #[command(about = "End the warning about replaced sign-in data after checking the devices")]
    DismissWarning,
}

#[derive(Subcommand)]
pub enum OrgCommand {
    #[command(
        about = "Print server-returned organization audit metadata as JSON Lines",
        long_about = "Print server-returned organization audit metadata as JSON Lines. Each line has seq, at and event, with account, device and subject when present. Each page uses a signed request. Errors go to stderr, including with --json. If a later page fails, the command exits nonzero and stdout may contain earlier pages."
    )]
    AuditExport {
        #[arg(help = "Organization ID in lowercase hex")]
        org: String,
        #[arg(
            long,
            default_value_t = 0,
            value_name = "SEQ",
            help = "Start after this audit sequence number"
        )]
        after: i64,
        #[arg(
            long,
            value_name = "COUNT",
            help = "Stop after writing at most this many audit entries"
        )]
        limit: Option<usize>,
    },
    #[command(
        about = "Download one organization's verified audit report as JSON Lines",
        long_about = "Download one organization's verified audit report as JSON Lines. The server checks the whole ledger before it returns a page, and each page uses a signed request. The lines match obsidian-server audit-export --org. Errors go to stderr, including with --json. If a later page fails, the command exits nonzero and stdout may contain earlier pages."
    )]
    AuditReport {
        #[arg(help = "Organization ID in lowercase hex")]
        org: String,
        #[arg(
            long,
            default_value_t = 0,
            value_name = "SEQ",
            help = "Start after this audit sequence number"
        )]
        after: i64,
        #[arg(
            long,
            value_name = "COUNT",
            help = "Stop after writing at most this many audit entries"
        )]
        limit: Option<usize>,
    },
    #[command(
        about = "Hand the organizations you own over to your new account keys",
        long_about = "Hand the organizations you own over to your new account keys. Replacing the account keys does this already; run it when that did not finish. It needs the replaced keys, which this device keeps until every organization is handed over. Somebody who stole a replaced key could have changed the recovery key or the policy, so the command shows both and signs them again only after you confirm them. Several key changes are handed over one after another, and a handover this device already signed is sent again unchanged. Recovery enrolments end with the handover, so members enrol again. Members see the change once and are asked to compare your new fingerprint."
    )]
    HandOver {
        #[arg(help = "Organization ID in lowercase hex [default: every organization you own]")]
        org: Option<String>,
        #[arg(
            long,
            value_name = "HEX",
            requires = "org",
            help = "Fingerprint of the organization's recovery key, to confirm that you made it"
        )]
        recovery_key: Option<String>,
        #[arg(
            long,
            value_name = "FILE",
            requires = "org",
            conflicts_with = "recovery_key",
            help = "Replace the recovery key with the public key in this file"
        )]
        new_recovery_key: Option<PathBuf>,
        #[arg(
            long,
            requires = "org",
            conflicts_with_all = ["recovery_key", "new_recovery_key"],
            help = "Hand over without a recovery key"
        )]
        no_recovery_key: bool,
        #[arg(
            long,
            value_name = "HEX",
            requires = "org",
            help = "Hash of the organization's policy, to confirm the rules shown with it"
        )]
        policy: Option<String>,
    },
    #[command(
        about = "Restart an organization you own when its old keys are lost for good",
        long_about = "Restart an organization you own when its old keys are lost for good. It is refused while this device still has those keys; run `obsidian server org hand-over` then, also on another device that has them. The first run changes nothing and shows the owner's keys, the policy rules and the recovery key; a second run with the policy's hash restarts the organization with your current keys. The organization keeps its name, groups, vaults and rules. Its recovery key and every recovery enrolment end. Until a member has compared your new fingerprint with you in person or by call and confirmed it, their device accepts neither the organization's policy nor a recovery key. Vaults you share are not held back. A restart cannot be undone. A restart this device already signed is sent again unchanged. It is saved in the vault file, and version 1.1.0 or older can no longer open that file afterwards."
    )]
    RestartOwner {
        #[arg(help = "Organization ID in lowercase hex")]
        org: String,
        #[arg(
            long,
            value_name = "HEX",
            help = "Hash of the organization's policy, to confirm the restart shown with it"
        )]
        policy: Option<String>,
    },
    #[command(
        about = "Confirm an organization owner who started again with new keys",
        long_about = "Confirm an organization owner who started again with new keys because the old ones were lost, or any owner after this device forgot the organization. Without options it confirms no restart and shows the keys this device trusted, the keys the server shows now and the policy rules. Ask the owner for their fingerprint in person or by call, then pass it with the policy's hash. A wrong or older fingerprint and the hash of another policy are refused, and so is a policy older than the last one this device saw. Afterwards this device never accepts the earlier keys again, and your recovery enrolments in the organization have ended."
    )]
    ConfirmOwner {
        #[arg(help = "Organization ID in lowercase hex")]
        org: String,
        #[arg(
            long,
            value_name = "HEX",
            help = "64-character lowercase hex fingerprint the owner told you in person or by call"
        )]
        owner_fingerprint: Option<String>,
        #[arg(
            long,
            value_name = "HEX",
            requires = "owner_fingerprint",
            help = "Hash of the organization's policy, to confirm the rules shown with it"
        )]
        policy: Option<String>,
    },
    #[command(
        about = "Forget what this device saved about one organization after a server showed it a false state",
        long_about = "Forget what this device saved about one organization after a server showed it a false state, so that it refuses the real organization. This is the last resort, not a way around a refusal: a refusal can also mean that the server is attacking you, so ask the owner in person or by call first. It never contacts the server. The first run changes nothing and shows the saved owner's fingerprint, policy version and recovery key version; a second run with the shown hash forgets exactly that. Afterwards this device cannot notice an older owner, policy or recovery key any more, and it accepts nothing from the organization until you type the owner's newest fingerprint with `obsidian server org confirm-owner`, also after a restart. An owner whose old keys are lost runs `obsidian server org restart-owner` instead. Your vaults, your account keys and the replaced keys an organization may still need stay."
    )]
    Forget {
        #[arg(help = "Organization ID in lowercase hex")]
        org: String,
        #[arg(
            long,
            value_name = "HEX",
            help = "Hash shown by the first run, to forget exactly that saved state"
        )]
        state: Option<String>,
    },
    #[command(
        subcommand,
        about = "See or withdraw an organization's recovery access to your account"
    )]
    Recovery(OrgRecoveryCommand),
}

#[derive(Subcommand)]
pub enum OrgRecoveryCommand {
    #[command(
        about = "Check the organization's recovery key and policy and list your own enrolments",
        long_about = "Check the organization's recovery key and policy against the owner's signature and list your own recovery enrolments. The first check on a device needs the owner's fingerprint; later checks reuse it and refuse a policy or recovery key older than the last one seen. The first check is saved in the vault file, and version 1.1.0 or older can no longer open that file afterwards."
    )]
    Status {
        #[arg(help = "Organization ID in lowercase hex")]
        org: String,
        #[arg(
            long,
            value_name = "HEX",
            help = "64-character lowercase hex fingerprint of the organization owner, compared with them in person or by call"
        )]
        owner_fingerprint: Option<String>,
    },
    #[command(
        about = "Revoke every recovery enrolment you made in the organization",
        long_about = "Revoke every recovery enrolment you made in the organization. This also works after you left it. It fails and names what is left when an enrolment was signed with account keys you have since replaced. The server keeps its sealed copy of the account key, and copies somebody already has stay too; `obsidian account rotate-keys` replaces the account keys."
    )]
    Revoke {
        #[arg(help = "Organization ID in lowercase hex")]
        org: String,
    },
}

#[derive(Subcommand)]
pub enum ServerCommand {
    #[command(subcommand, about = "Manage an organization on the linked server")]
    Org(OrgCommand),
    #[command(about = "Register this account on a server and upload the vault")]
    Signup {
        url: String,
        #[arg(
            long,
            help = "Contact address for recovery notices; not verified and never used to sign in"
        )]
        email: Option<String>,
        #[arg(
            long,
            help = "Confirm that every device you sign in on runs a version after 1.0.0; needed after a restore added vaults"
        )]
        all_devices_updated: bool,
    },
    #[command(about = "Set up this computer from an account on a server")]
    Signin {
        url: String,
        #[arg(
            long,
            help = "The Account ID: the Account ID line of the recovery kit, or the Account line of `obsidian server status` on a signed-in device"
        )]
        account: String,
        #[arg(long, help = "Read the Secret Key from this recovery kit file")]
        kit_file: Option<std::path::PathBuf>,
    },
    #[command(about = "Show the linked server and when each vault last synced")]
    Status,
    #[command(about = "Show whether the linked server or given URL is in maintenance")]
    Maintenance {
        #[arg(help = "Server URL to check instead of the linked server")]
        url: Option<String>,
    },
    #[command(about = "Show public capabilities and signup policy of a server")]
    Info {
        #[arg(help = "Server URL to inspect instead of the linked server")]
        url: Option<String>,
    },
    #[command(about = "Recover a forgotten password with the Recovery Key after a 7-day hold")]
    Recover {
        url: String,
        #[arg(
            long,
            help = "The Account ID: the Account ID line of the recovery kit, or the Account line of `obsidian server status` on a signed-in device"
        )]
        account: String,
        #[arg(
            long,
            help = "Write the recovery kit to this new file (on Unix, readable only by you); if it cannot be written after the key is replaced, the kit is shown on the terminal instead, never on redirected output"
        )]
        kit_file: Option<std::path::PathBuf>,
    },
    #[command(about = "Set or clear the contact address for recovery notices")]
    Email {
        #[arg(
            required_unless_present = "clear",
            help = "Contact address for recovery notices; not verified and never used to sign in"
        )]
        address: Option<String>,
        #[arg(
            long,
            conflicts_with = "address",
            help = "Clear the stored address instead of setting one"
        )]
        clear: bool,
    },
    #[command(about = "Show account recoveries on hold, or cancel them")]
    Recovery {
        #[arg(long, help = "Cancel every recovery on hold")]
        cancel: bool,
    },
}

#[derive(Subcommand)]
pub enum VaultCommand {
    Create {
        name: String,
    },
    List,
    #[command(about = "Delete a vault and move its items into the personal vault")]
    Delete {
        vault: String,
        #[arg(long, help = "Put the moved items in the trash")]
        trash: bool,
    },
}

#[derive(Args)]
pub struct ItemFields {
    #[arg(long)]
    pub title: Option<String>,
    #[arg(long)]
    pub username: Option<String>,
    #[arg(long = "url")]
    pub urls: Vec<String>,
    #[arg(long = "tag")]
    pub tags: Vec<String>,
    #[arg(
        long,
        help = "Ask for the item password (no echo), or read it from stdin"
    )]
    pub password: bool,
    #[arg(
        long,
        help = "Ask for an otpauth URI or Base32 secret, or read it from stdin"
    )]
    pub totp: bool,
    #[arg(
        long,
        value_name = "TEXT",
        help = "A note; without TEXT, ask for it or read the rest of stdin, so it stays out of the shell history"
    )]
    pub note: Option<Option<String>>,
    #[arg(
        long = "field",
        value_name = "NAME[:TYPE][=VALUE]",
        help = "A custom field; TYPE is text (default), url, email, phone, date, number or multiline; without =VALUE, ask for it or read it from stdin"
    )]
    pub custom: Vec<String>,
    #[arg(
        long,
        value_name = "FILE",
        help = "Store this .env file of NAME=VALUE entries as the hidden contents field of an env-file item; a quoted value may span lines, and a CRLF inside it is read as LF when the item is used"
    )]
    pub env_file: Option<PathBuf>,
}

#[derive(Subcommand)]
pub enum ItemCommand {
    Add {
        #[arg(long)]
        vault: Option<String>,
        #[arg(long, default_value = "login")]
        kind: String,
        #[command(flatten)]
        fields: ItemFields,
    },
    Get {
        item: String,
        #[arg(long, help = "Show hidden fields")]
        reveal: bool,
        #[arg(long, value_name = "FIELD", help = "Copy a field to the clipboard")]
        copy: Option<String>,
    },
    Edit {
        item: String,
        #[command(flatten)]
        fields: ItemFields,
    },
    Rm {
        item: String,
        #[arg(long, help = "Delete an item that is already in the trash")]
        forever: bool,
    },
    Restore {
        item: String,
        #[arg(long, help = "Restore this entry of the item's history instead")]
        version: Option<usize>,
    },
    List {
        #[arg(long)]
        vault: Option<String>,
        #[arg(long, help = "List the trash")]
        trash: bool,
    },
    History {
        item: String,
    },
    #[command(about = "Encrypt a file and attach it to an item (needs a linked server)")]
    Attach {
        item: String,
        file: PathBuf,
        #[arg(long, help = "Name to store instead of the file name")]
        name: Option<String>,
    },
    #[command(about = "List an item's attachments")]
    Attachments {
        item: String,
    },
    #[command(about = "Download and decrypt an attachment into a new file")]
    Download {
        item: String,
        attachment: String,
        #[arg(long, short)]
        out: PathBuf,
    },
    #[command(about = "Remove an attachment from an item and delete it on the server")]
    Detach {
        item: String,
        attachment: String,
    },
}

#[derive(Args)]
pub struct LinkSettings {
    #[arg(
        long,
        default_value = "7d",
        value_parser = lifetime,
        help = "How long the link opens, in hours or days, such as 12h or 7d; 1 hour to 30 days"
    )]
    pub expires: u64,
    #[arg(
        long,
        default_value_t = 5,
        value_parser = clap::value_parser!(u64).range(1..=MAX_LINK_VIEWS),
        help = "How many times the link opens"
    )]
    pub views: u64,
    #[arg(long, conflicts_with = "views", help = "Set no limit on views")]
    pub unlimited: bool,
    #[arg(
        long,
        help = "Also require a generated passcode, shown once, to send separately"
    )]
    pub passcode: bool,
}

impl LinkSettings {
    pub fn view_limit(&self) -> Option<u64> {
        (!self.unlimited).then_some(self.views)
    }
}

fn lifetime(text: &str) -> Result<u64, String> {
    let unit = match text.chars().last() {
        Some('h') => 3600,
        Some('d') => 24 * 3600,
        _ => return Err("use hours or days, such as 12h or 7d".to_owned()),
    };
    text[..text.len() - 1]
        .parse::<u64>()
        .ok()
        .and_then(|number| number.checked_mul(unit))
        .filter(|secs| (MIN_LINK_LIFETIME_SECS..=MAX_LINK_LIFETIME_SECS).contains(secs))
        .ok_or_else(|| "choose 1 hour to 30 days".to_owned())
}

#[derive(Subcommand)]
pub enum ShareCommand {
    #[command(about = "Make a link to a copy of an item as it is now, and print it")]
    Item {
        item: String,
        #[command(flatten)]
        settings: LinkSettings,
        #[arg(
            long,
            help = "Include the one-time code secret; whoever opens the link can make codes from then on"
        )]
        one_time_code: bool,
        #[arg(long, help = "Leave out the attachments")]
        without_files: bool,
    },
    #[command(about = "Make a link to a text, asked for on one line or read from stdin")]
    Text {
        #[arg(long, help = "A title to show above the text")]
        title: Option<String>,
        #[command(flatten)]
        settings: LinkSettings,
    },
    #[command(about = "List your links, open and ended, with their views")]
    List,
    #[command(about = "Stop a link and delete its copy on the server")]
    Revoke {
        #[arg(help = "The id that `obsidian share list` shows")]
        link: String,
    },
    #[command(about = "Open a link, asked for or read from stdin; this uses one view")]
    Open {
        #[arg(
            long,
            short,
            value_name = "FOLDER",
            help = "Save the attachments in this folder"
        )]
        out: Option<PathBuf>,
    },
}

pub(crate) fn service_grant_lifetime(text: &str) -> Result<u64, String> {
    span(
        text,
        1..=MAX_SERVICE_GRANT_LIFETIME_SECS,
        "choose between 1 second and 366 days",
    )
}

pub(crate) fn emergency_wait(text: &str) -> Result<u64, String> {
    span(
        text,
        MIN_WAITING_PERIOD_SECS..=MAX_WAITING_PERIOD_SECS,
        "choose between 24 hours and 365 days",
    )
}

fn span(text: &str, allowed: RangeInclusive<u64>, outside: &str) -> Result<u64, String> {
    let unit = match text.chars().last() {
        Some('s') => 1,
        Some('m') => 60,
        Some('h') => 3600,
        Some('d') => 24 * 3600,
        _ => {
            return Err("use seconds, minutes, hours or days, such as 30m, 12h or 7d".to_owned());
        }
    };
    text[..text.len() - 1]
        .parse::<u64>()
        .ok()
        .and_then(|number| number.checked_mul(unit))
        .filter(|secs| allowed.contains(secs))
        .ok_or_else(|| outside.to_owned())
}

#[derive(Subcommand)]
pub enum ServiceAccountCommand {
    #[command(about = "Show this account's signed public identity for service-account grants")]
    Identity {
        #[arg(
            long,
            short,
            value_name = "FILE",
            help = "Write the signed public identity to this new file"
        )]
        out: Option<PathBuf>,
    },
    #[command(about = "Create and register a scoped service-account grant")]
    Create {
        #[arg(
            long,
            value_name = "FILE",
            help = "Signed public identity file of the service account"
        )]
        service_identity: PathBuf,
        #[arg(
            long,
            value_name = "HEX",
            help = "Expected 64-character lowercase hex fingerprint of the service account identity"
        )]
        service_fingerprint: Option<String>,
        #[arg(
            long = "vault",
            value_name = "VAULT:ROLE",
            help = "Grant access to a vault as VAULT:view or VAULT:edit; required, repeat for more"
        )]
        vaults: Vec<String>,
        #[arg(
            long,
            default_value = "7d",
            value_parser = service_grant_lifetime,
            help = "How long the grant stays valid, such as 30m, 12h or 7d; at most 366 days"
        )]
        expires: u64,
        #[arg(
            long,
            default_value_t = 1,
            value_parser = clap::value_parser!(u64).range(1..),
            help = "Monotonic grant epoch (at least 1)"
        )]
        epoch: u64,
    },
    #[command(about = "Fetch and verify a service-account grant")]
    Inspect {
        #[arg(help = "Service-account grant token ID in lowercase hex")]
        token: String,
        #[arg(
            long,
            value_name = "FILE",
            help = "Pinned signed public identity file of the grant issuer"
        )]
        issuer_identity: Option<PathBuf>,
        #[arg(
            long,
            value_name = "HEX",
            help = "Expected 64-character lowercase hex fingerprint of the issuer identity"
        )]
        issuer_fingerprint: Option<String>,
        #[arg(
            long,
            value_name = "FILE",
            help = "Signed public identity file of the service account"
        )]
        service_identity: Option<PathBuf>,
        #[arg(
            long,
            value_name = "HEX",
            help = "Expected 64-character lowercase hex fingerprint of the service account identity"
        )]
        service_fingerprint: Option<String>,
    },
    #[command(
        about = "Print one approved value as the service account, for a CI step: a field, or a whole env-file item"
    )]
    Read {
        #[command(flatten)]
        granted: GrantedValue,
        #[arg(long, help = "Print the value even when it would land on the terminal")]
        reveal: bool,
    },
    #[command(
        about = "Change one field of an item in a vault granted with edit, as the service account; one of the owner's devices stores it at its next sync"
    )]
    Write {
        #[command(flatten)]
        granted: GrantedValue,
    },
    #[command(
        about = "Revoke a service-account grant, remove the service account from its vaults and replace the account keys, which also ends emergency access you gave"
    )]
    Revoke {
        #[arg(help = "Service-account grant token ID in lowercase hex")]
        token: String,
        #[arg(
            long,
            value_name = "TOKEN",
            help = "Another live grant to carry over to the new keys; repeat it for each one you still trust"
        )]
        keep: Vec<String>,
        #[arg(
            long,
            help = "Replace the keys even if that ends the service-account grants you did not keep"
        )]
        end_other_grants: bool,
    },
}

#[derive(Subcommand)]
pub enum EmergencyCommand {
    #[command(
        about = "Seal vaults to a trusted contact, released only after a waiting period you can deny"
    )]
    Create {
        #[arg(
            long,
            value_name = "FILE",
            help = "Signed public identity file of the contact, from their `obsidian service-account identity --out`"
        )]
        contact_identity: PathBuf,
        #[arg(
            long,
            value_name = "HEX",
            help = "64-character lowercase hex fingerprint of the contact, compared with them in person or by call"
        )]
        contact_fingerprint: String,
        #[arg(
            long = "vault",
            value_name = "VAULT",
            required = true,
            help = "Vault name or ID the contact can open after release; repeat for more"
        )]
        vaults: Vec<String>,
        #[arg(
            long,
            default_value = "7d",
            value_parser = emergency_wait,
            help = "How long a request waits before release, such as 48h or 7d; 24 hours to 365 days"
        )]
        wait: u64,
    },
    #[command(about = "Request emergency access as the trusted contact of a grant")]
    Request {
        #[arg(help = "Emergency grant ID in lowercase hex")]
        grant: String,
    },
    #[command(about = "Deny a pending emergency access request on a grant you own")]
    Deny {
        #[arg(help = "Emergency grant ID in lowercase hex")]
        grant: String,
    },
    #[command(about = "Revoke an emergency grant you own")]
    Revoke {
        #[arg(help = "Emergency grant ID in lowercase hex")]
        grant: String,
    },
    #[command(about = "List open emergency access requests on grants you own")]
    Requests,
    #[command(
        about = "Accept an emergency grant as its contact by pinning the owner's verified identity"
    )]
    Accept {
        #[arg(help = "Emergency grant ID in lowercase hex")]
        grant: String,
        #[arg(
            long,
            value_name = "FILE",
            help = "Signed public identity file of the owner, from their `obsidian service-account identity --out`"
        )]
        owner_identity: PathBuf,
        #[arg(
            long,
            value_name = "HEX",
            help = "64-character lowercase hex fingerprint of the owner, compared with them in person or by call"
        )]
        owner_fingerprint: String,
    },
    #[command(
        about = "Open a released emergency grant and list the granted vaults and item titles"
    )]
    Release {
        #[arg(help = "Emergency grant ID in lowercase hex")]
        grant: String,
    },
    #[command(about = "Show one item, or one of its fields, from a released emergency grant")]
    Get {
        #[arg(help = "Emergency grant ID in lowercase hex")]
        grant: String,
        #[arg(help = "Granted vault name or ID")]
        vault: String,
        #[arg(help = "Item title or ID prefix")]
        item: String,
        #[arg(long, value_name = "FIELD", help = "Print only this field's value")]
        field: Option<String>,
        #[arg(long, help = "Show hidden fields")]
        reveal: bool,
    },
    #[command(about = "Copy the items of a released emergency vault into one of your own vaults")]
    Copy {
        #[arg(help = "Emergency grant ID in lowercase hex")]
        grant: String,
        #[arg(help = "Granted vault name or ID")]
        vault: String,
        #[arg(
            long,
            value_name = "VAULT",
            help = "Your own vault name or ID to copy into"
        )]
        into: String,
        #[arg(
            long,
            help = "Copy again even though this release of the vault was already copied"
        )]
        again: bool,
    },
    #[command(
        about = "Forget an accepted emergency grant on this device and delete the older keys kept only to open it"
    )]
    Forget {
        #[arg(help = "Emergency grant ID in lowercase hex")]
        grant: String,
    },
}

impl Command {
    pub fn rebase(&mut self, directory: &Path) {
        match self {
            Command::Import(ImportArgs { file, .. })
            | Command::Ssh(SshCommand::Import { file, .. }) => *file = directory.join(&*file),
            Command::Export { out, .. }
            | Command::Backup(
                BackupCommand::Create { out } | BackupCommand::Restore { file: out },
            )
            | Command::Item(ItemCommand::Attach { file: out, .. })
            | Command::Item(ItemCommand::Download { out, .. })
            | Command::ServiceAccount(ServiceAccountCommand::Identity { out: Some(out) })
            | Command::ServiceAccount(ServiceAccountCommand::Create {
                service_identity: out,
                ..
            })
            | Command::Emergency(EmergencyCommand::Create {
                contact_identity: out,
                ..
            })
            | Command::Emergency(EmergencyCommand::Accept {
                owner_identity: out,
                ..
            }) => *out = directory.join(&*out),
            Command::ServiceAccount(
                ServiceAccountCommand::Read {
                    granted:
                        GrantedValue {
                            issuer_identity,
                            pin,
                            new_pin,
                            ..
                        },
                    ..
                }
                | ServiceAccountCommand::Write {
                    granted:
                        GrantedValue {
                            issuer_identity,
                            pin,
                            new_pin,
                            ..
                        },
                },
            ) => {
                for path in [Some(issuer_identity), pin.as_mut(), new_pin.as_mut()]
                    .into_iter()
                    .flatten()
                {
                    *path = directory.join(&*path);
                }
            }
            Command::ServiceAccount(ServiceAccountCommand::Inspect {
                issuer_identity,
                service_identity,
                ..
            }) => {
                if let Some(path) = issuer_identity {
                    *path = directory.join(&*path);
                }
                if let Some(path) = service_identity {
                    *path = directory.join(&*path);
                }
            }
            Command::Item(
                ItemCommand::Add {
                    fields:
                        ItemFields {
                            env_file: Some(file),
                            ..
                        },
                    ..
                }
                | ItemCommand::Edit {
                    fields:
                        ItemFields {
                            env_file: Some(file),
                            ..
                        },
                    ..
                },
            ) => *file = directory.join(&*file),
            _ => {}
        }
    }

    pub fn asks(&self, interactive: bool) -> Result<Vec<Ask>, CliError> {
        let mut asks = Vec::new();
        if let Command::Export { .. } = self {
            asks.push(Ask::Secret("Export password: "));
            if interactive {
                asks.push(Ask::Secret("Repeat the export password: "));
            }
            return Ok(asks);
        }
        if let Command::Backup(BackupCommand::Restore { .. }) = self {
            return Ok(vec![Ask::Secret("Recovery Key of the backed-up account: ")]);
        }
        if let Command::Share(ShareCommand::Text { .. }) = self {
            return Ok(vec![if interactive {
                Ask::Secret("Text to share: ")
            } else {
                Ask::Text("the shared text".to_owned())
            }]);
        }
        if let Command::ServiceAccount(ServiceAccountCommand::Write { .. }) = self {
            return Ok(vec![if interactive {
                Ask::Secret("New value: ")
            } else {
                Ask::Text("the new value".to_owned())
            }]);
        }
        let fields = match self {
            Command::Item(ItemCommand::Add { fields, .. } | ItemCommand::Edit { fields, .. }) => {
                fields
            }
            _ => return Ok(asks),
        };
        if fields.password {
            asks.push(Ask::Secret("Item password: "));
        }
        if fields.totp {
            asks.push(Ask::Secret("otpauth URI or Base32 secret: "));
        }
        for custom in &fields.custom {
            let (name, kind, value) = custom_field(custom)?;
            if value.is_none() {
                asks.push(match kind {
                    FieldKind::Multiline => Ask::Text(name.to_owned()),
                    _ => Ask::Line(name.to_owned()),
                });
            }
        }
        if fields.note == Some(None) {
            asks.push(Ask::Text("note".to_owned()));
        }
        Ok(asks)
    }
}

pub enum Ask {
    Secret(&'static str),
    Line(String),
    Text(String),
}

pub fn custom_field(input: &str) -> Result<(&str, FieldKind, Option<&str>), CliError> {
    let invalid = || {
        CliError::Invalid(
            "--field takes NAME[:TYPE][=VALUE] with TYPE text, url, email, phone, date, number or multiline"
                .to_owned(),
        )
    };
    let (name, value) = match input.split_once('=') {
        Some((name, value)) => (name, Some(value)),
        None => (input, None),
    };
    let (name, kind) = match name.rsplit_once(':') {
        Some((name, kind)) => (name, FieldKind::from_name(kind)),
        None => (name, FieldKind::Text),
    };
    match kind {
        FieldKind::Text
        | FieldKind::Url
        | FieldKind::Email
        | FieldKind::Phone
        | FieldKind::Date
        | FieldKind::Number
        | FieldKind::Multiline => Ok((name, kind, value)),
        _ => Err(invalid()),
    }
}
