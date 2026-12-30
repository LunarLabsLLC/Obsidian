use std::collections::HashMap;

use obsidian_model::{Field, FieldKind, Item, ItemKind, WEBSITE_FIELD, edited};
use obsidian_otp::{OtpKind, OtpUri};
use obsidian_vault::{FieldTagger, ItemId, Record, RecordEdit, VaultId};

use super::{ObsidianStore, hex, item, vault};
use crate::{ObsidianError, SecretBytes};

const USERNAME: &str = "username";
const PASSWORD: &str = "password";
const NOTE: &str = "note";

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ItemSummary {
    pub vault_id: String,
    pub item_id: String,
    pub kind: String,
    pub title: String,
    pub subtitle: String,
    pub host: Option<String>,
    pub updated_unix_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ItemFieldView {
    pub name: String,
    pub kind: String,
    pub concealed: bool,
    pub value: Option<String>,
    #[uniffi(default = None)]
    pub code_period: Option<u32>,
    #[uniffi(default = "")]
    pub id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ItemView {
    pub summary: ItemSummary,
    pub fields: Vec<ItemFieldView>,
}

#[derive(uniffi::Record)]
pub struct LoginInput {
    pub vault_id: String,
    pub item_id: Option<String>,
    pub title: String,
    pub username: String,
    pub password: Option<SecretBytes>,
    pub website: String,
    pub note: String,
    #[uniffi(default = None)]
    pub opened: Option<OpenedLogin>,
}

#[derive(uniffi::Record)]
pub struct OpenedLogin {
    pub title: String,
    pub username: String,
    pub website: String,
    pub note: String,
}

#[uniffi::export]
impl ObsidianStore {
    pub fn items(&self, query: Option<String>) -> Result<Vec<ItemSummary>, ObsidianError> {
        self.with(|session| {
            let wanted = query.unwrap_or_default().trim().to_lowercase();
            let mut found = Vec::new();
            for (vault, _) in session.store.vaults() {
                for (id, record) in session.store.items(vault)? {
                    if wanted.is_empty() || record.matches(&wanted) {
                        found.push(summary(vault, id, record));
                    }
                }
            }
            found.sort_by(|left, right| {
                right
                    .updated_unix_seconds
                    .cmp(&left.updated_unix_seconds)
                    .then_with(|| left.title.to_lowercase().cmp(&right.title.to_lowercase()))
            });
            Ok(found)
        })
    }

    pub fn item(&self, vault_id: String, item_id: String) -> Result<ItemView, ObsidianError> {
        self.with(|session| {
            let (vault, id) = (vault(&vault_id)?, item(&item_id)?);
            let record = session.store.item(vault, id)?;
            Ok(ItemView {
                summary: summary(vault, id, record),
                fields: identified(&session.fields, record)?
                    .into_iter()
                    .map(|(id, field)| {
                        let concealed = field.kind().is_concealed();
                        ItemFieldView {
                            name: record.item().shown_name(field).to_owned(),
                            kind: field.kind().name().to_owned(),
                            concealed,
                            value: if concealed { None } else { visible(field) },
                            code_period: code_period(field),
                            id,
                        }
                    })
                    .collect(),
            })
        })
    }

    pub fn can_edit_item(&self, vault_id: String, item_id: String) -> Result<bool, ObsidianError> {
        self.with(|session| {
            Ok(session
                .store
                .can_edit_item(vault(&vault_id)?, item(&item_id)?))
        })
    }

    pub fn reveal_field(
        &self,
        vault_id: String,
        item_id: String,
        field_name: String,
    ) -> Result<SecretBytes, ObsidianError> {
        self.reveal_field_inner(&vault_id, &item_id, &field_name, None)
    }

    pub fn reveal_field_in_generation(
        &self,
        vault_id: String,
        item_id: String,
        field_name: String,
        generation: u64,
    ) -> Result<SecretBytes, ObsidianError> {
        self.reveal_field_inner(&vault_id, &item_id, &field_name, Some(generation))
    }

    pub fn one_time_code(
        &self,
        vault_id: String,
        item_id: String,
        field_name: String,
        generation: u64,
    ) -> Result<SecretBytes, ObsidianError> {
        self.with(|session| {
            if session.generation != generation {
                return Err(ObsidianError::Locked);
            }
            let record = session.store.item(vault(&vault_id)?, item(&item_id)?)?;
            let otp =
                otp(named(&session.fields, record, &field_name)?).ok_or(ObsidianError::NotFound)?;
            let OtpKind::Totp { period } = otp.kind() else {
                return Err(ObsidianError::NotFound);
            };
            let now = super::sync::now_ms()? / 1000;
            let code = obsidian_otp::totp(otp.secret(), now, period, otp.algorithm(), otp.digits());
            Ok(SecretBytes::from(code.into_bytes()))
        })
    }

    pub fn save_login(&self, input: LoginInput) -> Result<String, ObsidianError> {
        self.save_login_inner(input, None)
    }

    pub fn save_login_in_generation(
        &self,
        input: LoginInput,
        generation: u64,
    ) -> Result<String, ObsidianError> {
        self.save_login_inner(input, Some(generation))
    }
}

impl ObsidianStore {
    fn reveal_field_inner(
        &self,
        vault_id: &str,
        item_id: &str,
        field_name: &str,
        generation: Option<u64>,
    ) -> Result<SecretBytes, ObsidianError> {
        self.with(|session| {
            if generation.is_some_and(|generation| session.generation != generation) {
                return Err(ObsidianError::Locked);
            }
            let record = session.store.item(vault(vault_id)?, item(item_id)?)?;
            let field = named(&session.fields, record, field_name)?;
            let text = field.as_text().ok_or(ObsidianError::NotFound)?;
            Ok(SecretBytes::from(text.as_bytes().to_vec()))
        })
    }

    fn save_login_inner(
        &self,
        input: LoginInput,
        generation: Option<u64>,
    ) -> Result<String, ObsidianError> {
        let title = input.title.trim();
        if title.is_empty() {
            return Err(ObsidianError::InvalidInput);
        }
        self.with(|session| {
            if generation.is_some_and(|generation| session.generation != generation) {
                return Err(ObsidianError::Locked);
            }
            let target = vault(&input.vault_id)?;
            let existing = input.item_id.as_deref().map(item).transpose()?;
            let previous = existing
                .map(|id| session.store.item(target, id))
                .transpose()?
                .map(Record::item);
            let opened = previous.and(input.opened.as_ref());
            let mut built = match previous {
                Some(current) => {
                    let mut copy = Item::from_cbor(&current.to_cbor()?)?;
                    if let Some(title) = edited(title, opened.map(|opened| opened.title.as_str())) {
                        copy.set_title(title)?;
                    }
                    copy
                }
                None => Item::new(ItemKind::Login, title)?,
            };
            set_login_fields(&mut built, &input, opened)?;
            match existing {
                Some(id) => {
                    session
                        .store
                        .edit_item(target, id, RecordEdit::Item(built))?;
                    Ok(hex(&id.0))
                }
                None => Ok(hex(&session.store.add_item(target, built)?.0)),
            }
        })
    }
}

fn identified<'a>(
    tagger: &FieldTagger,
    record: &'a Record,
) -> Result<Vec<(String, &'a Field)>, ObsidianError> {
    let mut twins = HashMap::new();
    record
        .display_fields()
        .map(|field| {
            let tag = tagger.tag(field)?;
            let twin = twins.entry(tag).or_insert(0);
            *twin += 1;
            Ok((format!("{}-{twin}", hex(&tag)), field))
        })
        .collect()
}

fn named<'a>(
    tagger: &FieldTagger,
    record: &'a Record,
    name_or_id: &str,
) -> Result<&'a Field, ObsidianError> {
    match record
        .display_fields()
        .find(|field| record.item().shown_name(field) == name_or_id)
    {
        Some(field) => Ok(field),
        None => identified(tagger, record)?
            .into_iter()
            .find_map(|(id, field)| (id == name_or_id).then_some(field))
            .ok_or(ObsidianError::NotFound),
    }
}

fn otp(field: &Field) -> Option<OtpUri> {
    (*field.kind() == FieldKind::Totp)
        .then(|| field.as_text())
        .flatten()
        .and_then(|uri| OtpUri::parse(uri).ok())
}

fn code_period(field: &Field) -> Option<u32> {
    match otp(field)?.kind() {
        OtpKind::Totp { period } => Some(period.seconds()),
        OtpKind::Hotp { .. } => None,
    }
}

fn set_login_fields(
    built: &mut Item,
    input: &LoginInput,
    opened: Option<&OpenedLogin>,
) -> Result<(), ObsidianError> {
    let password = input.password.as_ref().map(SecretBytes::text).transpose()?;
    let shown = opened.map(|opened| opened.website.trim());
    let site = edited(input.website.trim(), shown);
    let shown = site.and(shown);
    let website = built
        .websites()
        .chain(built.field(WEBSITE_FIELD))
        .find(|field| shown.is_none_or(|shown| field.as_text() == Some(shown)))
        .and_then(|field| {
            let mut stored = built.fields().iter();
            stored.position(|stored| std::ptr::eq(stored, field))
        });
    let mut stored = built.take_fields();
    let mut website = website.map(|index| stored.remove(index));
    let kept = |field: &Field| *field.kind() == FieldKind::Url;
    let mut typed = site
        .filter(|site| !site.is_empty())
        .map(|_| (0, !website.as_ref().is_some_and(kept)));
    let mut fields = Vec::new();
    for (name, kind, value) in [
        (
            USERNAME,
            FieldKind::Text,
            edited(
                input.username.trim(),
                opened.map(|opened| opened.username.as_str()),
            ),
        ),
        (PASSWORD, FieldKind::Hidden, password),
        (WEBSITE_FIELD, FieldKind::Url, site),
        (
            NOTE,
            FieldKind::Multiline,
            edited(input.note.trim(), opened.map(|opened| opened.note.as_str())),
        ),
    ] {
        let field = if name == WEBSITE_FIELD {
            typed = typed.map(|(_, added)| (fields.len(), added));
            website.take()
        } else {
            stored
                .iter()
                .position(|field| field.name() == name)
                .map(|index| stored.remove(index))
        };
        fields.extend(match (value, field) {
            (None, field) => field,
            (Some(""), field) => field.filter(|field| field.as_text().is_none()),
            (Some(text), Some(mut field))
                if *field.kind() == kind || field.as_text() == Some(text) =>
            {
                field.set_text(text)?;
                Some(field)
            }
            (Some(text), _) => Some(Field::text(name, kind, text)?),
        });
    }
    fields.extend(stored);
    built.set_fields(fields)?;
    Ok(built.settle_websites(typed.as_slice())?)
}

fn summary(vault: VaultId, id: ItemId, record: &Record) -> ItemSummary {
    let item = record.item();
    ItemSummary {
        vault_id: hex(&vault.0),
        item_id: hex(&id.0),
        kind: item.kind().name().to_owned(),
        title: item.title().to_owned(),
        subtitle: subtitle(record),
        host: item
            .urls()
            .into_iter()
            .find_map(Field::as_text)
            .and_then(host),
        updated_unix_seconds: record.updated(),
    }
}

fn subtitle(record: &Record) -> String {
    let visible = |field: &&Field| !field.kind().is_concealed();
    record
        .display_fields()
        .find(|field| field.name() == USERNAME)
        .filter(visible)
        .and_then(Field::as_text)
        .filter(|text| !text.is_empty())
        .or_else(|| {
            record
                .display_fields()
                .filter(visible)
                .filter(|field| matches!(field.kind(), FieldKind::Text | FieldKind::Email))
                .find_map(Field::as_text)
        })
        .unwrap_or_default()
        .to_owned()
}

fn visible(field: &Field) -> Option<String> {
    field
        .as_text()
        .map(str::to_owned)
        .or_else(|| field.as_bool().map(|value| value.to_string()))
}

fn host(url: &str) -> Option<String> {
    let rest = url
        .split_once("://")
        .map_or(url, |(_, rest)| rest)
        .split(['/', '?', '#'])
        .next()?;
    let host = rest.rsplit_once('@').map_or(rest, |(_, after)| after);
    let host = match host.strip_prefix('[') {
        Some(inside) => inside.split_once(']').map_or(host, |(address, _)| address),
        None => host.split(':').next().unwrap_or(host),
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NewProtection, PasswordProfile};

    const NEWER_LOGIN: &str = "a66176016474797065656c6f67696e657469746c65644d61696c666669656c647385a5646e616d6568757365726e616d65647479706564746578746576616c7565706d617261406578616d706c652e636f6d66636f6c6f757264626c75656773656374696f6e675369676e2d696ea4646e616d656870617373776f726464747970656668696464656e6576616c75656d6d61696c2070617373776f726467726f746174656419a500a3646e616d656375726c64747970656375726c6576616c7565781868747470733a2f2f6d61696c2e6578616d706c652e636f6da4646e616d65646e6f7465647479706564746578746576616c75656c52656e657720696e204d61796670696e6e6564f5a3646e616d65686c6f636174696f6e64747970656367656f6576616c7565a2636c61746535322e3532636c6f6e6531332e34306670696e6e6564f5687a2d667574757265820102";
    const EDITED_LOGIN: &str = "a66176016474797065656c6f67696e657469746c656c4578616d706c65204d61696c666669656c647384a5646e616d6568757365726e616d65647479706564746578746576616c7565746d6172612e6e6577406578616d706c652e636f6d66636f6c6f757264626c75656773656374696f6e675369676e2d696ea4646e616d656870617373776f726464747970656668696464656e6576616c75656d6d61696c2070617373776f726467726f746174656419a500a4646e616d65646e6f7465647479706564746578746576616c75656c52656e657720696e204d61796670696e6e6564f5a3646e616d65686c6f636174696f6e64747970656367656f6576616c7565a2636c61746535322e3532636c6f6e6531332e34306670696e6e6564f5687a2d667574757265820102";

    #[test]
    fn an_edit_keeps_the_members_a_newer_client_wrote() {
        let name = hex(&obsidian_crypto::random_bytes::<8>().unwrap());
        let dir = std::env::temp_dir().join(format!("obsidian-ffi-newer-{name}"));
        std::fs::create_dir(&dir).unwrap();
        let store = ObsidianStore::new(dir.join("vault.sqlite").to_string_lossy().into_owned());
        store
            .create(NewProtection::Password {
                password: b"long master password".to_vec().into(),
                profile: PasswordProfile::Standard,
            })
            .unwrap();
        let stored = data_encoding::HEXLOWER
            .decode(NEWER_LOGIN.as_bytes())
            .unwrap();
        let personal = store.vaults().unwrap()[0].id.clone();
        let target = vault(&personal).unwrap();
        let id = store
            .with(|session| Ok(session.store.add_item(target, Item::from_cbor(&stored)?)?))
            .unwrap();
        store
            .save_login(LoginInput {
                vault_id: personal,
                item_id: Some(hex(&id.0)),
                title: "Example Mail".to_owned(),
                username: "mara.new@example.com".to_owned(),
                password: None,
                website: String::new(),
                note: "Renew in May".to_owned(),
                opened: None,
            })
            .unwrap();
        let encoded = store
            .with(|session| Ok(session.store.item(target, id)?.item().to_cbor()?))
            .unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        let expected = data_encoding::HEXLOWER
            .decode(EDITED_LOGIN.as_bytes())
            .unwrap();
        assert_eq!(encoded.as_slice(), expected);
    }

    #[test]
    fn a_website_from_the_command_line_is_shown_and_edited_in_place() {
        let name = hex(&obsidian_crypto::random_bytes::<8>().unwrap());
        let dir = std::env::temp_dir().join(format!("obsidian-ffi-website-{name}"));
        std::fs::create_dir(&dir).unwrap();
        let store = ObsidianStore::new(dir.join("vault.sqlite").to_string_lossy().into_owned());
        store
            .create(NewProtection::Password {
                password: b"long master password".to_vec().into(),
                profile: PasswordProfile::Standard,
            })
            .unwrap();
        let personal = store.vaults().unwrap()[0].id.clone();
        let target = vault(&personal).unwrap();
        let mut item = Item::new(ItemKind::Login, "Example").unwrap();
        for (name, site) in [
            ("website", "https://one.example"),
            ("website-2", "https://two.example"),
        ] {
            item.push(Field::text(name, FieldKind::Url, site).unwrap())
                .unwrap();
        }
        let id = store
            .with(|session| Ok(session.store.add_item(target, item)?))
            .unwrap();
        let stored = || {
            store
                .with(|session| {
                    let fields = session.store.item(target, id)?.item().fields();
                    let line = |field: &Field| {
                        format!("{} {}", field.name(), field.as_text().unwrap_or_default())
                    };
                    Ok(fields.iter().map(line).collect::<Vec<_>>())
                })
                .unwrap()
        };
        let shown = || {
            let view = store.item(personal.clone(), hex(&id.0)).unwrap();
            view.fields
                .into_iter()
                .map(|field| format!("{} {}", field.name, field.value.unwrap()))
                .collect::<Vec<_>>()
        };
        let save = |website: &str| {
            store
                .save_login(LoginInput {
                    vault_id: personal.clone(),
                    item_id: Some(hex(&id.0)),
                    title: "Example".to_owned(),
                    username: String::new(),
                    password: None,
                    website: website.to_owned(),
                    note: String::new(),
                    opened: None,
                })
                .unwrap();
        };
        assert_eq!(
            shown(),
            ["url https://one.example", "website-2 https://two.example"]
        );
        assert_eq!(
            stored(),
            [
                "website https://one.example",
                "website-2 https://two.example"
            ]
        );
        save("https://new.example");
        assert_eq!(
            shown(),
            ["url https://new.example", "website-2 https://two.example"]
        );
        assert_eq!(
            stored(),
            [
                "website https://new.example",
                "website-2 https://two.example"
            ]
        );
        save("");
        assert_eq!(stored(), ["website-2 https://two.example"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_open_editor_changes_only_the_website_it_showed() {
        let opened = |website: &str| OpenedLogin {
            title: "Example".to_owned(),
            username: "mara".to_owned(),
            website: website.to_owned(),
            note: String::new(),
        };
        let save = |stored: &[(&str, FieldKind, &str)], shown: &str, typed: &str| {
            let mut built = Item::new(ItemKind::Login, "Example").unwrap();
            for (name, kind, value) in stored {
                built
                    .push(Field::text(name, kind.clone(), value).unwrap())
                    .unwrap();
            }
            let input = LoginInput {
                vault_id: String::new(),
                item_id: None,
                title: "Example".to_owned(),
                username: "mara".to_owned(),
                password: None,
                website: typed.to_owned(),
                note: String::new(),
                opened: None,
            };
            set_login_fields(&mut built, &input, Some(&opened(shown))).unwrap();
            let line = |field: &Field| format!("{}={}", field.name(), field.as_text().unwrap());
            built.fields().iter().map(line).collect::<Vec<_>>()
        };
        let url = |name, value| (name, FieldKind::Url, value);
        let both = [url("url", "one"), url("website-2", "two")];
        assert_eq!(save(&both, "one", "typed"), ["url=typed", "website-2=two"]);
        assert_eq!(save(&both, "one", "typed "), ["url=typed", "website-2=two"]);
        assert_eq!(save(&both, "one ", "typed"), ["url=typed", "website-2=two"]);
        assert_eq!(save(&both, "one", "two "), ["url=two"]);
        assert_eq!(save(&both, "one", ""), ["website-2=two"]);
        assert_eq!(save(&both, "one", "one"), ["url=one", "website-2=two"]);
        assert_eq!(save(&both, "one", "two"), ["url=two"]);
        assert_eq!(
            save(&both, "gone", "typed"),
            ["website-3=typed", "url=one", "website-2=two"]
        );
        assert_eq!(save(&both, "gone", ""), ["url=one", "website-2=two"]);
        assert_eq!(save(&both, "gone", "gone"), ["url=one", "website-2=two"]);
        assert_eq!(save(&both, "gone", "one"), ["url=one", "website-2=two"]);
        assert_eq!(
            save(&[url("website-2", "theirs")], "gone", "typed"),
            ["url=typed", "website-2=theirs"]
        );
        assert_eq!(save(&both, "two", "typed"), ["website-2=typed", "url=one"]);
        assert_eq!(
            save(&[url("url", "new")], "", "typed"),
            ["website-2=typed", "url=new"]
        );
        assert_eq!(save(&[], "", "typed"), ["url=typed"]);
        assert_eq!(save(&[], "gone", "typed"), ["url=typed"]);
        let both = [("url", FieldKind::Text, "not a url"), url("url", "one")];
        assert_eq!(save(&both[..1], "not a url", "typed"), ["url=typed"]);
        assert_eq!(
            save(&both, "not a url", "typed"),
            ["website-2=typed", "url=one"]
        );
    }

    #[test]
    fn an_editor_saved_late_keeps_a_website_changed_elsewhere() {
        let name = hex(&obsidian_crypto::random_bytes::<8>().unwrap());
        let dir = std::env::temp_dir().join(format!("obsidian-ffi-elsewhere-{name}"));
        std::fs::create_dir(&dir).unwrap();
        let store = ObsidianStore::new(dir.join("vault.sqlite").to_string_lossy().into_owned());
        store
            .create(NewProtection::Password {
                password: b"long master password".to_vec().into(),
                profile: PasswordProfile::Standard,
            })
            .unwrap();
        let personal = store.vaults().unwrap()[0].id.clone();
        let one = "https://one.example";
        let save =
            |item_id: Option<&String>, username: &str, website: &str, shown: Option<&str>| {
                store
                    .save_login(LoginInput {
                        vault_id: personal.clone(),
                        item_id: item_id.cloned(),
                        title: "Example".to_owned(),
                        username: username.to_owned(),
                        password: None,
                        website: website.to_owned(),
                        note: String::new(),
                        opened: shown.map(|website| OpenedLogin {
                            title: "Example".to_owned(),
                            username: "mara".to_owned(),
                            website: website.to_owned(),
                            note: String::new(),
                        }),
                    })
                    .unwrap()
            };
        let id = save(None, "mara", one, None);
        save(Some(&id), "theirs", "https://theirs.example", Some(one));
        let shown = || {
            let fields = store.item(personal.clone(), id.clone()).unwrap().fields;
            let line = |field: ItemFieldView| format!("{} {}", field.name, field.value.unwrap());
            let mut lines: Vec<String> = fields.into_iter().map(line).collect();
            lines.sort();
            lines
        };
        for _ in 0..2 {
            save(Some(&id), "mine", "https://mine.example", Some(one));
            assert_eq!(
                shown(),
                [
                    "url https://theirs.example",
                    "username mine",
                    "website-2 https://mine.example"
                ]
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn host_drops_scheme_port_and_path() {
        assert_eq!(
            host("https://Example.COM:8443/login?a=1"),
            Some("example.com".to_owned())
        );
        assert_eq!(
            host("http://user:pw@example.org/"),
            Some("example.org".to_owned())
        );
        assert_eq!(
            host("https://[2001:db8::1]:443/x"),
            Some("2001:db8::1".to_owned())
        );
        assert_eq!(host("https://"), None);
    }
}
