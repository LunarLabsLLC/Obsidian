use obsidian_model::{Field, FieldKind, Item, ItemKind};
use obsidian_otp::{Algorithm, Digits, OtpKind, OtpUri, Period, Secret};
use obsidian_vault::{ItemId, Record, RecordEdit, VaultId, VaultStore};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{Reply, Secrets, attachment, date_time, find_item, hex, unix_now, vault};
use crate::args::{ItemCommand, ItemFields};
use crate::error::CliError;

const MASK: &str = "••••••••";

pub fn execute(
    command: &ItemCommand,
    store: &mut VaultStore,
    secrets: &mut Secrets,
) -> Result<Reply, CliError> {
    match command {
        ItemCommand::Add {
            vault: target,
            kind,
            fields,
        } => {
            let target = vault(store, target.as_deref())?;
            let title = fields
                .title
                .as_deref()
                .ok_or_else(|| CliError::Invalid("an item needs --title".to_owned()))?;
            let mut item = Item::new(ItemKind::from_name(kind), title)?;
            apply_fields(&mut item, fields, secrets, Vec::new())?;
            let id = store.add_item(target, item)?;
            if !fields.tags.is_empty() {
                store.edit_item(target, id, RecordEdit::Tags(fields.tags.clone()))?;
            }
            Ok(Reply::new(
                format!("Added {title} ({})\n", hex(id.0)),
                json!({"id": hex(id.0), "vault": hex(target.0), "title": title}),
            ))
        }
        ItemCommand::Get { item, reveal, copy } => {
            let (vault, id) = find_item(store, item)?;
            let record = store.item(vault, id)?;
            let mut reply = show(store, vault, id, record, *reveal);
            if let Some(name) = copy {
                let field = record
                    .item()
                    .field(name)
                    .and_then(Field::as_text)
                    .ok_or_else(|| CliError::NotFound(format!("field {name}")))?;
                reply.copy = Some(Zeroizing::new(field.to_owned()));
            }
            Ok(reply)
        }
        ItemCommand::Edit { item, fields } => {
            let (vault, id) = find_item(store, item)?;
            let record = store.item(vault, id)?;
            let mut edited = Item::new(record.item().kind().clone(), record.item().title())?;
            let kept = record
                .item()
                .fields()
                .iter()
                .map(copy_field)
                .collect::<Result<Vec<_>, _>>()?;
            apply_fields(&mut edited, fields, secrets, kept)?;
            store.edit_item(vault, id, RecordEdit::Item(edited))?;
            if !fields.tags.is_empty() {
                store.edit_item(vault, id, RecordEdit::Tags(fields.tags.clone()))?;
            }
            Ok(Reply::new(
                format!("Updated {}\n", hex(id.0)),
                json!({"id": hex(id.0), "vault": hex(vault.0)}),
            ))
        }
        ItemCommand::Rm { item, forever } => {
            let (vault, id) = find_item(store, item)?;
            if *forever {
                store.delete_forever(vault, id)?;
                Ok(Reply::new(
                    format!("Deleted {} forever\n", hex(id.0)),
                    json!({"id": hex(id.0), "deleted": true}),
                ))
            } else {
                store.trash_item(vault, id)?;
                Ok(Reply::new(
                    format!("Moved {} to the trash\n", hex(id.0)),
                    json!({"id": hex(id.0), "trashed": true}),
                ))
            }
        }
        ItemCommand::Restore { item, version } => {
            let (vault, id) = find_item(store, item)?;
            match version {
                Some(index) => store.restore_revision(vault, id, *index)?,
                None => store.restore_item(vault, id)?,
            }
            Ok(Reply::new(
                format!("Restored {}\n", hex(id.0)),
                json!({"id": hex(id.0), "version": version}),
            ))
        }
        ItemCommand::List {
            vault: wanted,
            trash,
        } => {
            let ids: Vec<_> = if *trash {
                store.trash()
            } else {
                let wanted = wanted
                    .as_deref()
                    .map(|name| vault(store, Some(name)))
                    .transpose()?;
                let mut ids = Vec::new();
                for (vault, _) in store.vaults() {
                    if wanted.is_none_or(|wanted| wanted == vault) {
                        ids.extend(store.items(vault)?.into_iter().map(|(id, _)| (vault, id)));
                    }
                }
                ids
            };
            summaries(store, &ids)
        }
        ItemCommand::History { item } => {
            let (vault, id) = find_item(store, item)?;
            let record = store.item(vault, id)?;
            let mut text = String::new();
            let mut versions = Vec::new();
            for (index, revision) in record.history().iter().enumerate() {
                let title = revision.item()?.title().to_owned();
                text.push_str(&format!(
                    "{index}  {}  {title}\n",
                    date_time(revision.saved())
                ));
                versions.push(json!({"version": index, "saved": revision.saved(), "title": title}));
            }
            if versions.is_empty() {
                text.push_str("No earlier versions\n");
            }
            Ok(Reply::new(text, Value::Array(versions)))
        }
        ItemCommand::Attach { item, file, name } => {
            attachment::attach(store, item, file, name.as_deref())
        }
        ItemCommand::Attachments { item } => attachment::list(store, item),
        ItemCommand::Download {
            item,
            attachment: wanted,
            out,
        } => attachment::download(store, item, wanted, out),
        ItemCommand::Detach {
            item,
            attachment: wanted,
        } => attachment::detach(store, item, wanted),
    }
}

pub fn search(store: &VaultStore, query: &str) -> Result<Reply, CliError> {
    summaries(store, &store.search(query))
}

pub fn totp(store: &VaultStore, wanted: &str, copy: bool) -> Result<Reply, CliError> {
    let (vault, id) = find_item(store, wanted)?;
    let record = store.item(vault, id)?;
    let otp = record
        .otp()
        .ok_or_else(|| CliError::NotFound("a one-time code on this item".to_owned()))?;
    let OtpKind::Totp { period } = otp.kind() else {
        return Err(CliError::Invalid(
            "counter-based codes are not supported by the CLI".to_owned(),
        ));
    };
    let now = unix_now();
    let code = Zeroizing::new(obsidian_otp::totp(
        otp.secret(),
        now,
        period,
        otp.algorithm(),
        otp.digits(),
    ));
    let remaining = obsidian_otp::seconds_remaining(now, period);
    let mut reply = Reply::new(
        format!("{}  (valid for {remaining}s)\n", code.as_str()),
        json!({"code": code.as_str(), "seconds_remaining": remaining}),
    );
    if copy {
        reply.copy = Some(code);
    }
    Ok(reply)
}

fn summaries(store: &VaultStore, ids: &[(VaultId, ItemId)]) -> Result<Reply, CliError> {
    let mut text = String::new();
    let mut rows = Vec::new();
    for (vault, id) in ids {
        let record = store.item(*vault, *id)?;
        let vault_name = store
            .vault(*vault)
            .map(|vault| vault.name().to_owned())
            .unwrap_or_default();
        let username = record
            .item()
            .field("username")
            .filter(|field| !field.kind().is_concealed())
            .and_then(Field::as_text)
            .unwrap_or("");
        text.push_str(&format!(
            "{}  {}  {}  {username}\n",
            &hex(id.0)[..8],
            vault_name,
            record.item().title()
        ));
        rows.push(json!({
            "id": hex(id.0),
            "vault": vault_name,
            "title": record.item().title(),
            "type": record.item().kind().name(),
            "username": username,
            "tags": record.tags(),
        }));
    }
    if rows.is_empty() {
        text.push_str("No items\n");
    }
    Ok(Reply::new(text, Value::Array(rows)))
}

fn show(store: &VaultStore, vault: VaultId, id: ItemId, record: &Record, reveal: bool) -> Reply {
    let item = record.item();
    let vault_name = store
        .vault(vault)
        .map(|vault| vault.name().to_owned())
        .unwrap_or_default();
    let mut text = format!(
        "{:<10}{}\n{:<10}{}\n{:<10}{}\n{:<10}{}\n",
        "Title",
        item.title(),
        "Type",
        item.kind().name(),
        "Vault",
        vault_name,
        "ID",
        hex(id.0)
    );
    let mut fields = Vec::new();
    for field in item.fields() {
        let concealed = field.kind().is_concealed();
        let value = field.as_text().map(str::to_owned).or_else(|| {
            field
                .as_bool()
                .map(|value| value.to_string())
                .or_else(|| field.reference_id().map(|id| hex(id.0)))
        });
        let shown = match (&value, concealed && !reveal) {
            (_, true) => MASK.to_owned(),
            (Some(value), false) => value.clone(),
            (None, false) => String::new(),
        };
        text.push_str(&format!("{:<10}{shown}\n", field.name()));
        fields.push(json!({
            "name": field.name(),
            "type": field.kind().name(),
            "concealed": concealed,
            "value": if concealed && !reveal { Value::Null } else { value.map_or(Value::Null, Value::String) },
        }));
    }
    if !record.tags().is_empty() {
        text.push_str(&format!("{:<10}{}\n", "Tags", record.tags().join(", ")));
    }
    text.push_str(&format!(
        "{:<10}{}\n",
        "Updated",
        date_time(record.updated())
    ));
    if let Some(trashed) = record.trashed() {
        text.push_str(&format!("{:<10}{}\n", "Trashed", date_time(trashed)));
    }
    for attachment in record.attachments() {
        text.push_str(&format!(
            "{:<10}{} ({} bytes)\n",
            "Attached",
            attachment.name(),
            attachment.size()
        ));
    }
    Reply::new(
        text,
        json!({
            "id": hex(id.0),
            "vault": vault_name,
            "title": item.title(),
            "type": item.kind().name(),
            "fields": fields,
            "tags": record.tags(),
            "created": record.created(),
            "updated": record.updated(),
            "trashed": record.trashed(),
            "versions": record.history().len(),
            "attachments": attachment::summaries(record.attachments()),
        }),
    )
}

fn apply_fields(
    item: &mut Item,
    fields: &ItemFields,
    secrets: &mut Secrets,
    mut kept: Vec<Field>,
) -> Result<(), CliError> {
    if let Some(title) = &fields.title {
        item.set_title(title)?;
    }
    let mut set = |name: &str, kind: FieldKind, value: &str| -> Result<(), CliError> {
        let field = Field::text(name, kind, value)?;
        match kept.iter().position(|existing| existing.name() == name) {
            Some(index) => kept[index] = field,
            None => kept.push(field),
        }
        Ok(())
    };
    if let Some(username) = &fields.username {
        set("username", FieldKind::Text, username)?;
    }
    if fields.password {
        let password = secrets.pop_front().ok_or(CliError::NoPassword)?;
        set("password", FieldKind::Hidden, &password)?;
    }
    for (index, url) in fields.urls.iter().enumerate() {
        let name = match index {
            0 => "website".to_owned(),
            _ => format!("website-{}", index + 1),
        };
        set(&name, FieldKind::Url, url)?;
    }
    if fields.totp {
        let input = secrets.pop_front().ok_or(CliError::NoPassword)?;
        let account = fields
            .username
            .clone()
            .unwrap_or_else(|| item.title().to_owned());
        let uri = otp_uri(&input, item.title(), account)?;
        set("totp", FieldKind::Totp, &uri.to_uri())?;
    }
    if let Some(note) = &fields.note {
        set("note", FieldKind::Multiline, note)?;
    }
    for custom in &fields.custom {
        let (name, kind, value) = custom_field(custom)?;
        set(name, kind, value)?;
    }
    item.set_fields(kept)?;
    Ok(())
}

fn custom_field(input: &str) -> Result<(&str, FieldKind, &str), CliError> {
    let invalid = || {
        CliError::Invalid(
            "--field takes NAME[:TYPE]=VALUE with TYPE text, url, email, phone, date, number or multiline"
                .to_owned(),
        )
    };
    let (name, value) = input.split_once('=').ok_or_else(invalid)?;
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

fn otp_uri(input: &str, issuer: &str, account: String) -> Result<OtpUri, CliError> {
    let invalid = |_| CliError::Invalid("not an otpauth URI or Base32 secret".to_owned());
    if input.starts_with("otpauth://") {
        return OtpUri::parse(input).map_err(invalid);
    }
    let compact: Zeroizing<String> = Zeroizing::new(
        input
            .chars()
            .filter(|symbol| !symbol.is_whitespace() && *symbol != '-')
            .collect::<String>()
            .to_uppercase(),
    );
    OtpUri::new(
        OtpKind::Totp {
            period: Period::DEFAULT,
        },
        Secret::from_base32(&compact)
            .map_err(|_| CliError::Invalid("not an otpauth URI or Base32 secret".to_owned()))?,
        Algorithm::Sha1,
        Digits::DEFAULT,
        Some(issuer.to_owned()),
        account,
    )
    .map_err(invalid)
}

fn copy_field(field: &Field) -> Result<Field, CliError> {
    let copied = if let Some(text) = field.as_text() {
        Field::text(field.name(), field.kind().clone(), text)?
    } else if let Some(value) = field.as_bool() {
        Field::boolean(field.name(), value)?
    } else if let Some(id) = field.reference_id() {
        Field::reference(field.name(), id)?
    } else if let Some(id) = field.attachment_id() {
        Field::attachment(field.name(), id)?
    } else {
        return Err(CliError::Invalid(format!(
            "field {} has a type this CLI cannot edit",
            field.name()
        )));
    };
    match field.section() {
        Some(section) => Ok(copied.with_section(section)?),
        None => Ok(copied),
    }
}
