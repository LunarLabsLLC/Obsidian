use obsidian_model::{Field, FieldKind, Item, ItemKind};
use obsidian_otp::{Algorithm, Digits, OtpKind, OtpUri, Period, Secret};
use obsidian_vault::{ItemId, Record, RecordEdit, VaultId, VaultStore};
use qrcode::render::unicode::Dense1x2;
use qrcode::types::QrError;
use qrcode::{EcLevel, QrCode};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{Reply, Secrets, attachment, date_time, dotenv, find_item, hex, run, unix_now, vault};
use crate::args::{ItemCommand, ItemFields, custom_field};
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
            apply_fields(&mut item, fields, secrets)?;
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
            let vault_name = store
                .vault(vault)
                .map(|vault| vault.name().to_owned())
                .unwrap_or_default();
            let mut reply = show(&vault_name, id, record, *reveal);
            if let Some(name) = copy {
                let field = record
                    .item()
                    .field_or_website(name)
                    .and_then(Field::as_text)
                    .ok_or_else(|| CliError::NotFound(format!("field {name}")))?;
                reply.copy = Some(Zeroizing::new(field.to_owned()));
            }
            Ok(reply)
        }
        ItemCommand::Edit { item, fields } => {
            let (vault, id) = find_item(store, item)?;
            let edited = edited(store.item(vault, id)?.item(), fields, secrets)?;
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

pub fn setup_qr(store: &VaultStore, wanted: &str) -> Result<Reply, CliError> {
    let (vault, id) = find_item(store, wanted)?;
    let record = store.item(vault, id)?;
    if record.trashed().is_some() {
        return Err(CliError::Invalid("this item is in the trash".to_owned()));
    }
    let otp = record
        .otp()
        .ok_or_else(|| CliError::NotFound("a one-time code on this item".to_owned()))?;
    let uri = Zeroizing::new(otp.to_uri());
    Ok(Reply::new(setup_qr_text(&uri)?, json!({})))
}

fn setup_qr_text(uri: &str) -> Result<String, CliError> {
    let qr = QrCode::with_error_correction_level(uri.as_bytes(), EcLevel::M)
        .or_else(|error| match error {
            QrError::DataTooLong => QrCode::with_error_correction_level(uri.as_bytes(), EcLevel::L),
            other => Err(other),
        })
        .map_err(|_| CliError::Invalid("could not encode the setup QR code".to_owned()))?;
    let rows = Zeroizing::new(qr.render::<Dense1x2>().build());
    let mut text = String::with_capacity(rows.len() * 2 + 80);
    for row in rows.lines() {
        text.push_str("\x1b[30;47m");
        text.push_str(row);
        text.push_str("\x1b[0m\n");
    }
    text.push_str("Anyone who scans this code can generate the same one-time codes.\n");
    Ok(text)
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

pub fn field_value(field: &Field) -> Option<String> {
    field.as_text().map(str::to_owned).or_else(|| {
        field
            .as_bool()
            .map(|value| value.to_string())
            .or_else(|| field.reference_id().map(|id| hex(id.0)))
    })
}

pub fn show(vault_name: &str, id: ItemId, record: &Record, reveal: bool) -> Reply {
    let item = record.item();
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
        let value = field_value(field);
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

fn edited(current: &Item, fields: &ItemFields, secrets: &mut Secrets) -> Result<Item, CliError> {
    let mut edited = Item::from_cbor(&current.to_cbor()?)?;
    apply_fields(&mut edited, fields, secrets)?;
    Ok(edited)
}

fn set(item: &mut Item, name: &str, kind: FieldKind, value: &str) -> Result<(), CliError> {
    match item.field_mut(name) {
        Some(existing) if *existing.kind() == kind && existing.as_text().is_some() => {
            existing.set_text(value)?
        }
        Some(existing) => *existing = Field::text(name, kind, value)?,
        None => item.push(Field::text(name, kind, value)?)?,
    }
    Ok(())
}

fn apply_fields(
    item: &mut Item,
    fields: &ItemFields,
    secrets: &mut Secrets,
) -> Result<(), CliError> {
    if let Some(title) = &fields.title {
        item.set_title(title)?;
    }
    if let Some(username) = &fields.username {
        set(item, "username", FieldKind::Text, username)?;
    }
    if fields.password {
        let password = secrets.pop_front().ok_or(CliError::NoPassword)?;
        set(item, "password", FieldKind::Hidden, &password)?;
    }
    for (index, url) in fields.urls.iter().enumerate() {
        match item.website_mut(index) {
            Some(website) => website.set_text(url)?,
            None => {
                let name = item.new_website_name();
                set(item, &name, FieldKind::Url, url)?;
            }
        }
    }
    if fields.totp {
        let input = secrets.pop_front().ok_or(CliError::NoPassword)?;
        let account = fields
            .username
            .clone()
            .unwrap_or_else(|| item.title().to_owned());
        let uri = otp_uri(&input, item.title(), account)?;
        set(item, "totp", FieldKind::Totp, &uri.to_uri())?;
    }
    if let Some(note) = &fields.note {
        match note {
            Some(text) => set(item, "note", FieldKind::Multiline, text)?,
            None => {
                let text = secrets.pop_back().ok_or(CliError::NoPassword)?;
                set(item, "note", FieldKind::Multiline, &text)?;
            }
        }
    }
    for custom in &fields.custom {
        let (name, kind, value) = custom_field(custom)?;
        match value {
            Some(value) => set(item, name, kind, value)?,
            None => {
                let value = secrets.pop_front().ok_or(CliError::NoPassword)?;
                set(item, name, kind, &value)?;
            }
        }
    }
    if let Some(file) = &fields.env_file {
        let source = file.display().to_string();
        if *item.kind() != ItemKind::EnvFile {
            return Err(CliError::Invalid(format!(
                "--env-file needs an item of kind env-file, not {}",
                item.kind().name()
            )));
        }
        let contents = dotenv::read(file)?;
        if contents.trim().is_empty() {
            return Err(CliError::Invalid(format!("{source} is empty")));
        }
        let entries = dotenv::parse(&contents, &source)?;
        run::refuse_code_choosing(&entries, &source)?;
        set(item, "contents", FieldKind::Hidden, &contents)?;
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use data_encoding::HEXLOWER;

    use super::*;

    const NEWER_LICENSE: &str = "a66176016474797065676c6963656e7365657469746c6563436172666669656c647382a4646e616d6565706c617465647479706564746578746576616c7565664f425320314466636f6c6f757264626c7565a3646e616d65686c6f636174696f6e64747970656367656f6576616c7565a2636c61746535322e3532636c6f6e6531332e34306670696e6e6564f5687a2d6675747572658201a161614100";

    fn changes(title: &str, custom: &str) -> ItemFields {
        ItemFields {
            title: Some(title.to_owned()),
            username: None,
            urls: Vec::new(),
            tags: Vec::new(),
            password: false,
            totp: false,
            note: None,
            custom: vec![custom.to_owned()],
            env_file: None,
        }
    }

    #[test]
    fn the_setup_qr_code_is_drawn_dark_on_light_and_falls_back_to_low_correction() {
        let uri = "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example";
        let width = QrCode::with_error_correction_level(uri.as_bytes(), EcLevel::M)
            .unwrap()
            .width();
        let text = setup_qr_text(uri).unwrap();
        let rows: Vec<&str> = text.lines().collect();
        assert_eq!(rows.len(), (width + 8).div_ceil(2) + 1);
        assert!(rows[..rows.len() - 1].iter().all(|row| {
            row.starts_with("\x1b[30;47m")
                && row.ends_with("\x1b[0m")
                && row.chars().filter(|c| !c.is_ascii()).count() + row.matches(' ').count()
                    == width + 8
        }));
        let long = format!("otpauth://hotp/A?secret={}&counter=1", "a".repeat(2300));
        assert!(QrCode::with_error_correction_level(long.as_bytes(), EcLevel::M).is_err());
        assert!(setup_qr_text(&long).is_ok());
        assert!(setup_qr_text(&"A".repeat(8000)).is_err());
    }

    #[test]
    fn an_edit_keeps_the_members_a_newer_client_wrote() {
        let stored = HEXLOWER.decode(NEWER_LICENSE.as_bytes()).unwrap();
        let current = Item::from_cbor(&stored).unwrap();
        let edited = edited(
            &current,
            &changes("Family car", "plate=OBS 2E"),
            &mut Secrets::new(),
        )
        .unwrap();
        assert_eq!(edited.kind(), &ItemKind::License);
        assert_eq!(edited.title(), "Family car");
        assert_eq!(
            edited.field("plate").and_then(Field::as_text),
            Some("OBS 2E")
        );
        let encoded = edited.to_cbor().unwrap();
        for kept in [
            &b"z-future"[..],
            b"pinned",
            b"colour",
            b"blue",
            b"geo",
            b"13.40",
        ] {
            assert!(
                encoded.windows(kept.len()).any(|window| window == kept),
                "{}",
                String::from_utf8_lossy(kept)
            );
        }
    }
}
