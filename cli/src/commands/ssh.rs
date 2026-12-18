use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use data_encoding::BASE64;
use obsidian_model::{Field, FieldKind, Item, ItemKind};
use obsidian_ssh::{
    AgentHandler, AgentIdentity, KeyType, MAX_OPENSSH_LEN, NewKey, SignRequest, SshError, SshKey,
    UnixAgentConfig, UnixAgentServer, public_identity,
};
use obsidian_vault::{ItemId, Record, VaultId, VaultStore};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{Reply, Secrets, date_time, find_item, hex, same_name, server, vault};
use crate::args::{SshCommand, SshKeyType};
use crate::error::CliError;

const PLACEHOLDER_EMAIL: &str = "you@example.com";
const ALLOWED_SIGNERS_PATH: &str = "~/.ssh/allowed_signers";

struct PublicKeyInfo {
    key_type: KeyType,
    bits: u32,
    fingerprint: String,
    canonical_public_key: String,
    public_key: String,
}

impl PublicKeyInfo {
    fn warning(&self) -> Option<&'static str> {
        let advisory = self.key_type.advisory();
        advisory.is_warning().then_some(advisory.message())
    }
}

pub fn needs_passphrase(path: &Path) -> bool {
    read_key_file(path).is_ok_and(|raw| {
        matches!(
            SshKey::import(&raw, None),
            Err(SshError::PassphraseRequired)
        )
    })
}

pub fn execute(
    command: &SshCommand,
    store: &mut VaultStore,
    secrets: &mut Secrets,
) -> Result<Reply, CliError> {
    match command {
        SshCommand::Generate {
            title,
            key_type,
            vault: target,
        } => generate(store, title, *key_type, target.as_deref()),
        SshCommand::Import {
            file,
            title,
            vault: target,
        } => import(store, file, title.as_deref(), target.as_deref(), secrets),
        SshCommand::List { vault: wanted } => list(store, wanted.as_deref()),
        SshCommand::Show {
            item,
            public,
            fingerprint,
        } => show(store, item, *public, *fingerprint),
        SshCommand::GitConfig { item, email } => git_config(store, item, email.as_deref()),
        SshCommand::Agent { .. } => Err(CliError::Invalid(
            "this command does not use the store".to_owned(),
        )),
    }
}

pub struct LoadedAgentKey {
    identity: AgentIdentity,
    key: SshKey,
}

#[derive(Clone)]
struct CliAgentHandler {
    keys: Arc<Vec<LoadedAgentKey>>,
}

impl AgentHandler for CliAgentHandler {
    fn identities(&mut self) -> Result<Vec<AgentIdentity>, SshError> {
        Ok(self
            .keys
            .iter()
            .map(|entry| entry.identity.clone())
            .collect())
    }

    fn sign(&mut self, request: &SignRequest) -> Result<Vec<u8>, SshError> {
        let entry = self
            .keys
            .iter()
            .find(|entry| entry.identity.key_blob == request.key_blob)
            .ok_or(SshError::PublicKeyMismatch)?;
        entry
            .key
            .sign(&request.key_blob, &request.data, request.flags.bits())
    }
}

pub fn load_agent_keys(
    store: &VaultStore,
    wanted: Option<&str>,
) -> Result<Vec<LoadedAgentKey>, CliError> {
    let wanted = wanted.map(|name| vault(store, Some(name))).transpose()?;
    let mut loaded = Vec::new();
    for (vault_id, _) in store.vaults() {
        if wanted.is_some_and(|scope| scope != vault_id) {
            continue;
        }
        for (_, record) in store.items(vault_id)? {
            if record.trashed().is_some() {
                continue;
            }
            let item = record.item();
            if *item.kind() != ItemKind::SshKey {
                continue;
            }
            let Some(raw_private) = item
                .field("private-key")
                .and_then(Field::as_text)
                .map(str::trim)
                .filter(|value| !value.is_empty())
            else {
                continue;
            };
            let Ok(key) = SshKey::import(raw_private, None) else {
                continue;
            };
            let Ok(mut identity) = AgentIdentity::from_key(&key) else {
                continue;
            };
            if identity.comment.is_empty() {
                identity.comment = item.title().to_owned();
            }
            loaded.push(LoadedAgentKey { identity, key });
        }
    }
    Ok(loaded)
}

pub fn serve_agent(
    keys: Vec<LoadedAgentKey>,
    socket_path: &Path,
    timeout: Option<u64>,
    json_output: bool,
) -> Result<(), CliError> {
    if timeout == Some(0) {
        return Err(CliError::Invalid(
            "timeout must be at least 1 second".to_owned(),
        ));
    }
    #[cfg(target_os = "linux")]
    let _ = rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable);
    let key_count = keys.len();
    let server = UnixAgentServer::bind(socket_path, UnixAgentConfig::default())
        .map_err(|error| CliError::Agent(error.to_string()))?;
    let bound_path = server.socket_path().to_path_buf();
    let handler = CliAgentHandler {
        keys: Arc::new(keys),
    };
    let handle = server.spawn(handler)?;
    if json_output {
        let payload = json!({
            "socket": bound_path.display().to_string(),
            "keys": key_count,
            "timeout": timeout,
        });
        println!("{}", serde_json::to_string(&payload).unwrap_or_default());
    } else {
        println!(
            "SSH_AUTH_SOCK={}; export SSH_AUTH_SOCK;",
            bound_path.display()
        );
    }
    let _ = std::io::stdout().flush();
    match timeout {
        Some(seconds) => {
            std::thread::sleep(Duration::from_secs(seconds));
            handle.shutdown();
        }
        None => loop {
            std::thread::sleep(Duration::from_secs(60));
        },
    }
    Ok(())
}

fn generate(
    store: &mut VaultStore,
    title: &str,
    key_type: SshKeyType,
    target_vault: Option<&str>,
) -> Result<Reply, CliError> {
    let target = vault(store, target_vault)?;
    let key = SshKey::generate(new_key_for(key_type), title).map_err(ssh_error)?;
    store_key_item(store, target, title, &key)
}

fn import(
    store: &mut VaultStore,
    path: &Path,
    explicit_title: Option<&str>,
    target_vault: Option<&str>,
    secrets: &mut Secrets,
) -> Result<Reply, CliError> {
    let target = vault(store, target_vault)?;
    let raw = read_key_file(path)?;
    let key = match SshKey::import(&raw, None) {
        Ok(key) => key,
        Err(SshError::PassphraseRequired) => {
            let passphrase = secrets.pop_front().ok_or(CliError::NoPassword)?;
            SshKey::import(&raw, Some(passphrase.as_str())).map_err(ssh_error)?
        }
        Err(error) => return Err(ssh_error(error)),
    };
    let title = import_title(explicit_title, key.comment(), path);
    store_key_item(store, target, &title, &key)
}

fn read_key_file(path: &Path) -> Result<Zeroizing<String>, CliError> {
    let file = std::fs::File::open(path)
        .map_err(|_| CliError::Invalid(format!("cannot read {}", path.display())))?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_OPENSSH_LEN as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_OPENSSH_LEN {
        return Err(CliError::Invalid(format!(
            "{} is larger than the maximum supported OpenSSH key size",
            path.display()
        )));
    }
    let text = String::from_utf8(std::mem::take(&mut *bytes)).map_err(|_| {
        CliError::Invalid("the input is not a valid OpenSSH private key".to_owned())
    })?;
    Ok(Zeroizing::new(text))
}

fn import_title(explicit: Option<&str>, comment: &str, path: &Path) -> String {
    if let Some(title) = explicit.map(str::trim).filter(|value| !value.is_empty()) {
        return title.to_owned();
    }
    let comment = comment.trim();
    if !comment.is_empty() {
        return comment.to_owned();
    }
    if let Some(stem) = path
        .file_stem()
        .and_then(|value| value.to_str())
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return stem.to_owned();
    }
    "Imported SSH key".to_owned()
}

fn store_key_item(
    store: &mut VaultStore,
    target: VaultId,
    title: &str,
    key: &SshKey,
) -> Result<Reply, CliError> {
    let mut item = Item::new(ItemKind::SshKey, title)?;
    let info = populate_key(&mut item, key)?;
    let id = store.add_item(target, item)?;
    let vault_name = store
        .vault(target)
        .map(|vault| vault.name().to_owned())
        .unwrap_or_default();
    let warning = info.warning();
    let mut text = format!(
        "{:<13}{}\n{:<13}{}\n{:<13}{}\n{:<13}{}\n{:<13}{}\n{:<13}{}\n{:<13}{}\n",
        "Title",
        title,
        "ID",
        hex(id.0),
        "Vault",
        vault_name,
        "Type",
        info.key_type.algorithm(),
        "Bits",
        info.bits,
        "Fingerprint",
        info.fingerprint,
        "Public key",
        info.public_key,
    );
    if let Some(message) = warning {
        text.push_str(&format!("{:<13}{message}\n", "Warning"));
    }
    Ok(Reply::new(
        text,
        json!({
            "id": hex(id.0),
            "vault": vault_name,
            "title": title,
            "type": info.key_type.algorithm(),
            "bits": info.bits,
            "fingerprint": info.fingerprint,
            "public_key": info.public_key,
            "warning": warning,
        }),
    ))
}

fn new_key_for(key_type: SshKeyType) -> NewKey {
    match key_type {
        SshKeyType::Ed25519 => NewKey::Ed25519,
        SshKeyType::Rsa | SshKeyType::Rsa4096 => NewKey::Rsa4096,
        SshKeyType::Rsa3072 => NewKey::Rsa3072,
    }
}

fn ssh_error(error: SshError) -> CliError {
    CliError::Invalid(error.to_string())
}

fn populate_key(item: &mut Item, key: &SshKey) -> Result<PublicKeyInfo, CliError> {
    let private_key = key.private_openssh_unencrypted().map_err(ssh_error)?;
    let public_key = key.public_openssh().map_err(ssh_error)?;
    let canonical_public_key = key.canonical_public_openssh().map_err(ssh_error)?;
    let fingerprint = key.fingerprint();
    let info = PublicKeyInfo {
        key_type: key.key_type(),
        bits: key.bits(),
        fingerprint: fingerprint.clone(),
        canonical_public_key,
        public_key: public_key.clone(),
    };
    item.push(Field::text(
        "private-key",
        FieldKind::Hidden,
        private_key.as_str(),
    )?)?;
    item.push(Field::text(
        "public-key",
        FieldKind::Multiline,
        &public_key,
    )?)?;
    item.push(Field::text("fingerprint", FieldKind::Text, &fingerprint)?)?;
    Ok(info)
}

fn list(store: &VaultStore, wanted: Option<&str>) -> Result<Reply, CliError> {
    let wanted = wanted.map(|name| vault(store, Some(name))).transpose()?;
    let mut text = String::new();
    let mut rows = Vec::new();
    for (vault_id, vault_entry) in store.vaults() {
        if wanted.is_some_and(|scope| scope != vault_id) {
            continue;
        }
        let vault_name = vault_entry.name().to_owned();
        for (id, record) in store.items(vault_id)? {
            let item = record.item();
            if *item.kind() != ItemKind::SshKey {
                continue;
            }
            let inspected = item
                .field("public-key")
                .and_then(Field::as_text)
                .and_then(|raw| inspect_public_key(raw).ok());
            let key_type = inspected.as_ref().map(|info| info.key_type.algorithm());
            let bits = inspected.as_ref().map(|info| info.bits);
            let fingerprint = inspected
                .as_ref()
                .map(|info| info.fingerprint.clone())
                .or_else(|| stored_fingerprint(item));
            text.push_str(&format!(
                "{}  {}  {}  {}  {}\n",
                &hex(id.0)[..8],
                vault_name,
                item.title(),
                key_type.unwrap_or("-"),
                fingerprint.as_deref().unwrap_or("-"),
            ));
            rows.push(json!({
                "id": hex(id.0),
                "vault": vault_name,
                "title": item.title(),
                "type": key_type,
                "bits": bits,
                "fingerprint": fingerprint,
            }));
        }
    }
    if rows.is_empty() {
        text.push_str("No SSH keys\n");
    }
    Ok(Reply::new(text, Value::Array(rows)))
}

fn show(
    store: &VaultStore,
    wanted: &str,
    public_only: bool,
    fingerprint_only: bool,
) -> Result<Reply, CliError> {
    let (vault_id, id) = find_ssh_item(store, wanted)?;
    let record = store.item(vault_id, id)?;
    let info = inspect_record(record)?;
    let item = record.item();
    match (public_only, fingerprint_only) {
        (true, false) => Ok(Reply::new(
            format!("{}\n", info.public_key),
            json!({
                "id": hex(id.0),
                "title": item.title(),
                "public_key": info.public_key,
            }),
        )),
        (false, true) => Ok(Reply::new(
            format!("{}\n", info.fingerprint),
            json!({
                "id": hex(id.0),
                "title": item.title(),
                "fingerprint": info.fingerprint,
            }),
        )),
        (true, true) => Ok(Reply::new(
            format!("{}\n{}\n", info.fingerprint, info.public_key),
            json!({
                "id": hex(id.0),
                "title": item.title(),
                "fingerprint": info.fingerprint,
                "public_key": info.public_key,
            }),
        )),
        (false, false) => {
            let vault_name = store
                .vault(vault_id)
                .map(|vault| vault.name().to_owned())
                .unwrap_or_default();
            let warning = info.warning();
            let mut text = format!(
                "{:<13}{}\n{:<13}{}\n{:<13}{}\n{:<13}{}\n{:<13}{}\n{:<13}{}\n{:<13}{}\n",
                "Title",
                item.title(),
                "ID",
                hex(id.0),
                "Vault",
                vault_name,
                "Type",
                info.key_type.algorithm(),
                "Bits",
                info.bits,
                "Fingerprint",
                info.fingerprint,
                "Public key",
                info.public_key,
            );
            if let Some(message) = warning {
                text.push_str(&format!("{:<13}{message}\n", "Warning"));
            }
            if !record.tags().is_empty() {
                text.push_str(&format!("{:<13}{}\n", "Tags", record.tags().join(", ")));
            }
            text.push_str(&format!(
                "{:<13}{}\n",
                "Updated",
                date_time(record.updated())
            ));
            Ok(Reply::new(
                text,
                json!({
                    "id": hex(id.0),
                    "vault": vault_name,
                    "title": item.title(),
                    "type": info.key_type.algorithm(),
                    "bits": info.bits,
                    "fingerprint": info.fingerprint,
                    "public_key": info.public_key,
                    "tags": record.tags(),
                    "created": record.created(),
                    "updated": record.updated(),
                    "warning": warning,
                }),
            ))
        }
    }
}

fn git_config(store: &VaultStore, wanted: &str, email: Option<&str>) -> Result<Reply, CliError> {
    let email = email.map(validated_email).transpose()?;
    let (vault_id, id) = find_ssh_item(store, wanted)?;
    let record = store.item(vault_id, id)?;
    let info = inspect_record(record)?;
    let item = record.item();
    let vault_name = store
        .vault(vault_id)
        .map(|vault| vault.name().to_owned())
        .unwrap_or_default();
    let signing_key = format!("key::{}", info.canonical_public_key);
    let principal = email.as_deref().unwrap_or(PLACEHOLDER_EMAIL);
    let allowed_signers_entry = format!("{principal} {}", info.canonical_public_key);
    let git_config_lines = [
        "git config --global gpg.format ssh".to_owned(),
        format!("git config --global user.signingkey \"{signing_key}\""),
        "git config --global commit.gpgsign true".to_owned(),
        format!("git config --global gpg.ssh.allowedSignersFile {ALLOWED_SIGNERS_PATH}"),
    ];
    let warning = info.warning();
    let mut text = String::from("Git config:\n");
    for line in &git_config_lines {
        text.push_str(&format!("  {line}\n"));
    }
    text.push_str(&format!(
        "\nAllowed signers ({ALLOWED_SIGNERS_PATH}):\n  {allowed_signers_entry}\n"
    ));
    if email.is_none() {
        text.push_str("  Pass --email <address> to substitute your Git email.\n");
    }
    if let Some(message) = warning {
        text.push_str(&format!("\nWarning: {message}\n"));
    }
    Ok(Reply::new(
        text,
        json!({
            "id": hex(id.0),
            "vault": vault_name,
            "title": item.title(),
            "type": info.key_type.algorithm(),
            "bits": info.bits,
            "fingerprint": info.fingerprint,
            "public_key": info.canonical_public_key,
            "email": email,
            "signing_key": signing_key,
            "git_config": git_config_lines,
            "allowed_signers_entry": allowed_signers_entry,
            "warning": warning,
        }),
    ))
}

fn find_ssh_item(store: &VaultStore, wanted: &str) -> Result<(VaultId, ItemId), CliError> {
    let wanted_lower = wanted.to_lowercase();
    let mut by_title = Vec::new();
    let mut by_id = Vec::new();
    for (vault_id, _) in store.vaults() {
        for (id, record) in store.items(vault_id)? {
            let item = record.item();
            if *item.kind() != ItemKind::SshKey {
                continue;
            }
            if same_name(item.title(), wanted) {
                by_title.push((vault_id, id));
            } else if wanted.len() >= 4 && hex(id.0).starts_with(&wanted_lower) {
                by_id.push((vault_id, id));
            }
        }
    }
    let found = if by_title.is_empty() { by_id } else { by_title };
    match found.as_slice() {
        [one] => Ok(*one),
        [_, ..] => Err(CliError::Ambiguous(wanted.to_owned())),
        [] => {
            let (vault_id, id) = find_item(store, wanted)?;
            let record = store.item(vault_id, id)?;
            if record.trashed().is_some() {
                return Err(CliError::Invalid(format!("item {wanted} is in the trash")));
            }
            if *record.item().kind() != ItemKind::SshKey {
                return Err(CliError::Invalid(format!(
                    "item {} is not an ssh-key item",
                    record.item().title()
                )));
            }
            Err(CliError::NotFound(format!("item {wanted}")))
        }
    }
}

fn inspect_record(record: &Record) -> Result<PublicKeyInfo, CliError> {
    let item = record.item();
    let raw = item
        .field("public-key")
        .and_then(Field::as_text)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| CliError::Invalid(format!("item {} has no public key", item.title())))?;
    inspect_public_key(raw)
}

fn inspect_public_key(raw: &str) -> Result<PublicKeyInfo, CliError> {
    let (blob, fingerprint) = public_identity(raw).map_err(ssh_error)?;
    let (key_type, bits) = parse_public_blob(&blob)
        .ok_or_else(|| CliError::Invalid("the public key format is not supported".to_owned()))?;
    let canonical_public_key = format!("{} {}", key_type.algorithm(), BASE64.encode(&blob));
    let public_key = match safe_comment(raw) {
        Some(comment) => format!("{canonical_public_key} {comment}"),
        None => canonical_public_key.clone(),
    };
    Ok(PublicKeyInfo {
        key_type,
        bits,
        fingerprint,
        canonical_public_key,
        public_key,
    })
}

fn parse_public_blob(blob: &[u8]) -> Option<(KeyType, u32)> {
    let mut cursor = blob;
    let algorithm = read_ssh_bytes(&mut cursor)?;
    match algorithm {
        b"ssh-ed25519" => {
            let key = read_ssh_bytes(&mut cursor)?;
            (key.len() == 32 && cursor.is_empty()).then_some((KeyType::Ed25519, 256))
        }
        b"ssh-rsa" => {
            let _e = read_ssh_bytes(&mut cursor)?;
            let n = read_ssh_bytes(&mut cursor)?;
            if !cursor.is_empty() {
                return None;
            }
            let first_nonzero = n.iter().position(|&byte| byte != 0)?;
            let significant = &n[first_nonzero..];
            let bits = u32::try_from(significant.len().checked_mul(8)?)
                .ok()?
                .checked_sub(significant[0].leading_zeros())?;
            Some((KeyType::Rsa, bits))
        }
        _ => None,
    }
}

fn read_ssh_bytes<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len_bytes, rest) = input.split_at_checked(4)?;
    let len = usize::try_from(u32::from_be_bytes(len_bytes.try_into().ok()?)).ok()?;
    let (value, rest) = rest.split_at_checked(len)?;
    *input = rest;
    Some(value)
}

fn safe_comment(raw: &str) -> Option<&str> {
    let (_, after_alg) = split_ws_once(raw.trim())?;
    let (_, comment) = split_ws_once(after_alg)?;
    let comment = comment.trim();
    (!comment.is_empty() && !comment.chars().any(char::is_control)).then_some(comment)
}

fn split_ws_once(text: &str) -> Option<(&str, &str)> {
    let index = text.find(char::is_whitespace)?;
    let (head, rest) = text.split_at(index);
    Some((head, rest.trim_start()))
}

fn stored_fingerprint(item: &Item) -> Option<String> {
    item.field("fingerprint")
        .and_then(Field::as_text)
        .map(str::trim)
        .filter(|value| !value.is_empty() && !value.chars().any(char::is_control))
        .map(str::to_owned)
}

fn validated_email(raw: &str) -> Result<String, CliError> {
    server::email(raw)?;
    let trimmed = raw.trim();
    if trimmed.contains(['*', '?']) {
        return Err(CliError::Invalid(format!(
            "{raw} contains wildcard characters not allowed in allowed_signers"
        )));
    }
    Ok(trimmed.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_key_inspection_matches_generated_keys() {
        for (new_key, comment, expected_type, expected_bits) in [
            (NewKey::Ed25519, "laptop key", KeyType::Ed25519, 256),
            (NewKey::Rsa3072, "rsa-3072", KeyType::Rsa, 3072),
            (NewKey::Rsa4096, "", KeyType::Rsa, 4096),
        ] {
            let key = SshKey::generate(new_key, comment).unwrap();
            let public = key.public_openssh().unwrap();
            let info = inspect_public_key(&public).unwrap();
            assert_eq!(info.key_type, expected_type);
            assert_eq!(info.bits, expected_bits);
            assert_eq!(info.fingerprint, key.fingerprint());
            assert_eq!(
                info.canonical_public_key,
                key.canonical_public_openssh().unwrap()
            );
            assert_eq!(info.public_key, public);
        }
    }

    #[test]
    fn control_characters_in_public_key_comment_are_dropped() {
        let key = SshKey::generate(NewKey::Ed25519, "clean").unwrap();
        let canonical = key.canonical_public_openssh().unwrap();
        let tainted = format!("{canonical} bad\u{1b}[2Jcomment");
        let info = inspect_public_key(&tainted).unwrap();
        assert_eq!(info.public_key, canonical);
        assert_eq!(info.canonical_public_key, canonical);
        assert_eq!(info.fingerprint, key.fingerprint());
    }

    #[test]
    fn malformed_public_keys_are_rejected() {
        for raw in ["", "not-a-key", "ssh-ed25519 invalid-base64"] {
            assert!(inspect_public_key(raw).is_err(), "{raw:?}");
        }
    }

    #[test]
    fn email_validation_accepts_addresses_and_rejects_injection() {
        assert_eq!(
            validated_email("Alice@Example.com").unwrap(),
            "Alice@Example.com"
        );
        assert_eq!(
            validated_email(" dev@obsidian.invalid ").unwrap(),
            "dev@obsidian.invalid"
        );
        for bad in [
            "",
            "no-at-sign",
            "alice@example.com\nevil@example.com",
            "alice@example.com extra",
            "*@example.com",
            "a?@example.com",
            "a,b@example.com",
        ] {
            assert!(validated_email(bad).is_err(), "{bad:?}");
        }
    }
}
