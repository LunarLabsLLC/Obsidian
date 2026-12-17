use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::path::Path;

use obsidian_import::{DuplicateKey, Format, MAX_FILE_LEN, Source, duplicate_key};
use obsidian_vault::{ImportEntry, ImportTarget, VaultId, VaultStore};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{Reply, Secrets, count, hex, same_name, server, vault};
use crate::args::{ImportArgs, SourceFormat};
use crate::error::CliError;

#[derive(Clone, PartialEq, Eq)]
enum Target {
    Existing(VaultId),
    New(String),
}

struct Group {
    target: Target,
    name: String,
    folders: HashSet<String>,
    new_folders: Vec<String>,
    entries: Vec<ImportEntry>,
}

pub fn needs_password(path: &Path) -> bool {
    read(path).is_ok_and(|file| obsidian_import::needs_password(&file))
}

fn read(path: &Path) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let file = std::fs::File::open(path)
        .map_err(|_| CliError::Invalid(format!("cannot read {}", path.display())))?;
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_FILE_LEN as u64 + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}

pub fn import(
    store: &mut VaultStore,
    args: &ImportArgs,
    secrets: &mut Secrets,
) -> Result<Reply, CliError> {
    let file = read(&args.file)?;
    let password = if obsidian_import::needs_password(&file) {
        Some(secrets.pop_front().ok_or(CliError::NoPassword)?)
    } else {
        None
    };
    let import = obsidian_import::parse(&file, password.as_ref().map(|value| value.as_bytes()))?;
    check_format(args.format, import.format)?;
    let forced = args
        .vault
        .as_deref()
        .map(|name| vault(store, Some(name)))
        .transpose()?;
    let mut known: HashMap<DuplicateKey, bool> = HashMap::new();
    for (id, _) in store.vaults() {
        for (_, record) in store.items(id)? {
            known.insert(duplicate_key(record.item()), true);
        }
    }
    let read_count = import.items.len() + import.skipped.len();
    let mut groups: Vec<Group> = Vec::new();
    let mut by_type: BTreeMap<String, usize> = BTreeMap::new();
    let mut duplicates = Vec::new();
    let mut warnings = Vec::new();
    for imported in import.items {
        let title = imported.item.title().to_owned();
        let kind = imported.item.kind().name().to_owned();
        let key = duplicate_key(&imported.item);
        if let Some(existing) = known.get(&key) {
            duplicates.push(json!({
                "title": title,
                "type": kind,
                "matches": if *existing { "existing item" } else { "earlier item in the file" },
                "imported": args.allow_duplicates,
            }));
            if !args.allow_duplicates {
                continue;
            }
        }
        known.entry(key).or_insert(false);
        if !imported.warnings.is_empty() {
            warnings.push(json!({
                "title": title,
                "warnings": imported.warnings.iter().map(ToString::to_string).collect::<Vec<_>>(),
            }));
        }
        *by_type.entry(kind).or_default() += 1;
        let target = match (forced, imported.vault.as_deref()) {
            (Some(id), _) => Target::Existing(id),
            (None, Some(name)) => named(store, name)?,
            (None, None) => Target::Existing(store.personal_vault()),
        };
        let index = match groups.iter().position(|group| group.target == target) {
            Some(index) => index,
            None => {
                groups.push(group(store, target)?);
                groups.len() - 1
            }
        };
        let group = &mut groups[index];
        if let Some(folder) = &imported.folder
            && !group.folders.contains(folder)
        {
            group.folders.insert(folder.clone());
            group.new_folders.push(folder.clone());
        }
        group.entries.push(ImportEntry {
            item: imported.item,
            folder: imported.folder,
            tags: imported.tags,
        });
    }
    let accepted: usize = groups.iter().map(|group| group.entries.len()).sum();
    let skipped: Vec<Value> = import
        .skipped
        .iter()
        .map(|skipped| {
            json!({
                "title": skipped.source_name,
                "reason": skipped.reason.to_string(),
            })
        })
        .collect();
    let vaults: Vec<Value> = groups
        .iter()
        .map(|group| {
            json!({
                "name": group.name,
                "new": matches!(group.target, Target::New(_)),
                "items": group.entries.len(),
                "new_folders": group.new_folders,
            })
        })
        .collect();
    let mut report = json!({
        "format": import.format.name(),
        "dry_run": args.dry_run,
        "read": read_count,
        "to_import": accepted,
        "imported": 0,
        "by_type": by_type,
        "vaults": vaults,
        "duplicates": duplicates,
        "skipped": skipped,
        "warnings": warnings,
        "ignored_columns": import.ignored_columns,
    });
    if !args.dry_run && accepted > 0 {
        apply(store, groups)?;
        report["imported"] = json!(accepted);
    }
    let text = render(&report, args, import.format);
    Ok(Reply::new(text, report))
}

fn check_format(wanted: SourceFormat, found: Format) -> Result<(), CliError> {
    let matches = match wanted {
        SourceFormat::Auto => true,
        SourceFormat::Bitwarden => found.source() == Source::Bitwarden,
        SourceFormat::Proton => found.source() == Source::Proton,
        SourceFormat::OnePassword => found.source() == Source::OnePassword,
        SourceFormat::Keepass => found.source() == Source::KeePass,
        SourceFormat::Lastpass => found.source() == Source::LastPass,
        SourceFormat::Dashlane => found.source() == Source::Dashlane,
        SourceFormat::Browser => found.source() == Source::Browser,
        SourceFormat::Apple => found.source() == Source::Apple,
        SourceFormat::Csv => found.source() == Source::Csv,
        SourceFormat::Obsidian => found.source() == Source::Obsidian,
    };
    if matches {
        Ok(())
    } else {
        Err(CliError::Invalid(format!(
            "the file is a {} file, not the format given with --format",
            found.name()
        )))
    }
}

fn named(store: &VaultStore, name: &str) -> Result<Target, CliError> {
    let matches: Vec<_> = store
        .vaults()
        .into_iter()
        .filter(|(_, vault)| same_name(vault.name(), name))
        .map(|(id, _)| id)
        .collect();
    match matches.as_slice() {
        [] => Ok(Target::New(name.to_owned())),
        [id] => Ok(Target::Existing(*id)),
        _ => Err(CliError::Ambiguous(format!("vault {name}"))),
    }
}

fn group(store: &VaultStore, target: Target) -> Result<Group, CliError> {
    let (name, folders) = match &target {
        Target::Existing(id) => (
            store
                .vault(*id)
                .map(|vault| vault.name().to_owned())
                .unwrap_or_else(|| hex(id.0)),
            store
                .folders(*id)?
                .into_iter()
                .filter(|(_, folder)| folder.parent().is_none())
                .map(|(_, folder)| folder.name().to_owned())
                .collect(),
        ),
        Target::New(name) => (name.clone(), HashSet::new()),
    };
    Ok(Group {
        target,
        name,
        folders,
        new_folders: Vec::new(),
        entries: Vec::new(),
    })
}

fn apply(store: &mut VaultStore, groups: Vec<Group>) -> Result<(), CliError> {
    if store.linked_server().is_none() {
        let batch = groups
            .into_iter()
            .map(|group| {
                let target = match group.target {
                    Target::Existing(id) => ImportTarget::Vault(id),
                    Target::New(name) => ImportTarget::NewVault(name),
                };
                (target, group.entries)
            })
            .collect();
        store.import_batch(batch).map_err(nothing_imported)?;
        return Ok(());
    }
    let mut created = Vec::new();
    let mut batch = Vec::new();
    for group in groups {
        let id = match group.target {
            Target::Existing(id) => id,
            Target::New(name) => match server::create_vault(store, &name) {
                Ok(id) => {
                    created.push(id);
                    id
                }
                Err(error) => return Err(roll_back(store, &created, error)),
            },
        };
        batch.push((ImportTarget::Vault(id), group.entries));
    }
    match store.import_batch(batch) {
        Ok(_) => Ok(()),
        Err(error) => Err(roll_back(store, &created, error.into())),
    }
}

fn roll_back(store: &mut VaultStore, created: &[VaultId], error: CliError) -> CliError {
    let left: Vec<String> = created
        .iter()
        .filter(|id| !remove_vault(store, **id))
        .map(|id| hex(id.0))
        .collect();
    if left.is_empty() {
        nothing_imported(error)
    } else {
        CliError::Invalid(format!(
            "nothing was imported ({error}); {} could not be removed: {}; delete {} with `obsidian vault delete`",
            count(left.len(), "new empty vault"),
            left.join(", "),
            if left.len() == 1 { "it" } else { "them" }
        ))
    }
}

fn remove_vault(store: &mut VaultStore, vault: VaultId) -> bool {
    #[cfg(debug_assertions)]
    if std::env::var_os("OBSIDIAN_TEST_FAIL_VAULT_DELETE").is_some() {
        return false;
    }
    server::delete_vault(store, vault, false).is_ok()
}

fn nothing_imported(error: impl std::fmt::Display) -> CliError {
    CliError::Invalid(format!("nothing was imported: {error}"))
}

fn render(report: &Value, args: &ImportArgs, format: Format) -> String {
    let list = |key: &str| report[key].as_array().cloned().unwrap_or_default();
    let number = |value: &Value| value.as_u64().unwrap_or(0) as usize;
    let mut text = format!(
        "{}: {} read\n",
        format.name(),
        count(number(&report["read"]), "item")
    );
    let by_type: Vec<String> = report["by_type"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(kind, count)| format!("{count} {kind}"))
        .collect();
    let verb = if args.dry_run {
        "Would import"
    } else {
        "Importing"
    };
    text.push_str(&format!(
        "{verb} {}{}\n",
        count(number(&report["to_import"]), "item"),
        if by_type.is_empty() {
            String::new()
        } else {
            format!(": {}", by_type.join(", "))
        }
    ));
    for vault in list("vaults") {
        let folders: Vec<&str> = vault["new_folders"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        text.push_str(&format!(
            "  into {} ({}): {}{}\n",
            vault["name"].as_str().unwrap_or(""),
            if vault["new"].as_bool() == Some(true) {
                "new vault"
            } else {
                "existing vault"
            },
            count(number(&vault["items"]), "item"),
            if folders.is_empty() {
                String::new()
            } else {
                format!(
                    ", {}: {}",
                    count(folders.len(), "new folder"),
                    folders.join(", ")
                )
            }
        ));
    }
    let duplicates = list("duplicates");
    if !duplicates.is_empty() {
        let found = count(duplicates.len(), "duplicate");
        if args.allow_duplicates {
            text.push_str(&format!("{found} kept by --allow-duplicates\n"));
        } else {
            text.push_str(&format!(
                "{found} skipped; pass --allow-duplicates to import {}\n",
                if duplicates.len() == 1 { "it" } else { "them" }
            ));
        }
        for duplicate in &duplicates {
            text.push_str(&format!(
                "  {} ({}) matches an {}\n",
                duplicate["title"].as_str().unwrap_or(""),
                duplicate["type"].as_str().unwrap_or(""),
                duplicate["matches"].as_str().unwrap_or("")
            ));
        }
    }
    let skipped = list("skipped");
    if !skipped.is_empty() {
        text.push_str(&format!("{} not imported:\n", count(skipped.len(), "item")));
        for item in &skipped {
            text.push_str(&format!(
                "  {}: {}\n",
                item["title"].as_str().unwrap_or("untitled item"),
                item["reason"].as_str().unwrap_or("")
            ));
        }
    }
    let warnings = list("warnings");
    if !warnings.is_empty() {
        text.push_str("Warnings:\n");
        for item in &warnings {
            let notes: Vec<&str> = item["warnings"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            text.push_str(&format!(
                "  {}: {}\n",
                item["title"].as_str().unwrap_or(""),
                notes.join("; ")
            ));
        }
    }
    let ignored: Vec<String> = list("ignored_columns")
        .iter()
        .filter_map(|column| column.as_str().map(str::to_owned))
        .collect();
    if !ignored.is_empty() {
        text.push_str(&format!(
            "{} not imported: {}\n",
            count(ignored.len(), "column"),
            ignored.join(", ")
        ));
    }
    if args.dry_run {
        text.push_str("Dry run: nothing was changed.\n");
    } else {
        text.push_str(&format!(
            "Imported {}.\n",
            count(number(&report["imported"]), "item")
        ));
    }
    if !format.is_encrypted() {
        text.push_str(
            "The source file holds your secrets in plain text; delete it when you no longer need it.\n",
        );
    }
    text
}
