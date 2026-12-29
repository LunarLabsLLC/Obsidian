use std::collections::BTreeMap;

use obsidian_import::{KnownItems, MAX_FILE_LEN};
use obsidian_model::FieldKind;
use obsidian_vault::{ImportEntry, ImportTarget};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::error::{AppError, AppResult};
use crate::vault::Session;

pub struct PendingImport {
    pub name: String,
    bytes: Zeroizing<Vec<u8>>,
    entries: Vec<ImportEntry>,
}

#[derive(Serialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct KindCount {
    pub kind: String,
    pub count: usize,
    pub with_code: usize,
}

#[derive(Serialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SkippedEntry {
    pub title: Option<String>,
    pub reason: String,
}

#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Preview {
    pub file: String,
    pub format: Option<String>,
    pub needs_password: bool,
    pub kinds: Vec<KindCount>,
    pub total: usize,
    pub duplicates: usize,
    pub skipped: Vec<SkippedEntry>,
    pub ignored_columns: Vec<String>,
    pub warnings: usize,
}

fn import_error(error: obsidian_import::ImportError) -> AppError {
    AppError::Invalid(error.to_string())
}

impl Session {
    pub fn import_read(&self, path: &std::path::Path) -> AppResult<Preview> {
        use std::io::Read;
        let mut bytes = Zeroizing::new(Vec::new());
        std::fs::File::open(path)?
            .take(MAX_FILE_LEN as u64 + 1)
            .read_to_end(&mut bytes)?;
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        self.import_parse(name, bytes, None)
    }

    pub fn import_unlock(&self, password: &str) -> AppResult<Preview> {
        let pending = self
            .import
            .lock()
            .map_err(|_| AppError::Locked)?
            .take()
            .ok_or_else(|| AppError::Invalid("choose a file first".to_owned()))?;
        self.import_parse(pending.name, pending.bytes, Some(password))
    }

    pub fn import_parse(
        &self,
        name: String,
        bytes: Zeroizing<Vec<u8>>,
        password: Option<&str>,
    ) -> AppResult<Preview> {
        if password.is_none() && obsidian_import::needs_password(&bytes) {
            *self.import.lock().map_err(|_| AppError::Locked)? = Some(PendingImport {
                name: name.clone(),
                bytes,
                entries: Vec::new(),
            });
            return Ok(Preview {
                file: name,
                format: None,
                needs_password: true,
                kinds: Vec::new(),
                total: 0,
                duplicates: 0,
                skipped: Vec::new(),
                ignored_columns: Vec::new(),
                warnings: 0,
            });
        }
        let import =
            obsidian_import::parse(&bytes, password.map(str::as_bytes)).map_err(import_error)?;
        let mut known = self.with(|open| {
            let mut known = KnownItems::default();
            for (vault, _) in open.store.vaults() {
                for (_, record) in open.store.items(vault)? {
                    known.insert(record.item(), true);
                }
            }
            Ok(known)
        })?;
        let mut kinds: BTreeMap<String, (usize, usize)> = BTreeMap::new();
        let (mut duplicates, mut warnings) = (0, 0);
        let mut entries = Vec::new();
        for imported in import.items {
            if known.find_duplicate(&imported.item).is_some() {
                duplicates += 1;
                continue;
            }
            known.insert(&imported.item, false);
            warnings += usize::from(!imported.warnings.is_empty());
            let count = kinds
                .entry(imported.item.kind().name().to_owned())
                .or_default();
            count.0 += 1;
            count.1 += usize::from(
                imported
                    .item
                    .fields()
                    .iter()
                    .any(|field| *field.kind() == FieldKind::Totp),
            );
            entries.push(ImportEntry {
                item: imported.item,
                folder: imported.folder,
                tags: imported.tags,
            });
        }
        let preview = Preview {
            file: name.clone(),
            format: Some(import.format.name().to_owned()),
            needs_password: false,
            kinds: kinds
                .into_iter()
                .map(|(kind, (count, with_code))| KindCount {
                    kind,
                    count,
                    with_code,
                })
                .collect(),
            total: entries.len(),
            duplicates,
            skipped: import
                .skipped
                .into_iter()
                .map(|skipped| SkippedEntry {
                    title: skipped.source_name,
                    reason: skipped.reason.to_string(),
                })
                .collect(),
            ignored_columns: import.ignored_columns,
            warnings,
        };
        *self.import.lock().map_err(|_| AppError::Locked)? = Some(PendingImport {
            name,
            bytes: Zeroizing::new(Vec::new()),
            entries,
        });
        Ok(preview)
    }

    pub fn import_apply(&self, vault: &str) -> AppResult<usize> {
        let pending = self
            .import
            .lock()
            .map_err(|_| AppError::Locked)?
            .take()
            .filter(|pending| pending.bytes.is_empty())
            .ok_or_else(|| AppError::Invalid("choose a file first".to_owned()))?;
        let target = crate::vault::items::vault_id(vault)?;
        let count = pending.entries.len();
        self.with(|open| {
            open.store
                .import_batch(vec![(ImportTarget::Vault(target), pending.entries)])
                .map_err(|error| AppError::Invalid(format!("nothing was imported: {error}")))
        })?;
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use obsidian_model::{Field, FieldKind, Item, ItemKind};

    use crate::vault::testing::{PASSWORD, Scratch};

    const BITWARDEN: &str = r#"{"items":[
        {"type":1,"name":"Example Travel","login":{"username":"nina","password":"keep-this-1!"}},
        {"type":6,"name":"Office door"}
    ]}"#;

    const CSV: &str = "name,username,password,loyalty_points\nExample Shop,nina,keep-this-2!,420\n";

    fn preview_of(name: &str, body: &str) -> super::Preview {
        let scratch = Scratch::new("import-skipped");
        scratch
            .session
            .create_account(PASSWORD, None, None)
            .unwrap();
        let file = scratch.session.dir.join(name);
        std::fs::write(&file, body).unwrap();
        scratch.session.import_read(&file).unwrap()
    }

    #[test]
    fn a_preview_names_the_entries_the_parser_dropped() {
        let preview = preview_of("bitwarden.json", BITWARDEN);
        assert_eq!(preview.total, 1);
        assert_eq!(
            preview.skipped,
            vec![super::SkippedEntry {
                title: Some("Office door".to_owned()),
                reason: "item type 6 is not supported".to_owned(),
            }]
        );
    }

    #[test]
    fn a_preview_names_the_csv_columns_the_parser_ignored() {
        let preview = preview_of("export.csv", CSV);
        assert_eq!(preview.total, 1);
        assert!(preview.skipped.is_empty());
        assert_eq!(preview.ignored_columns, vec!["loyalty_points".to_owned()]);
    }

    #[test]
    fn a_login_with_a_new_website_is_imported_next_to_the_stored_one() {
        let scratch = Scratch::new("import-websites");
        let session = &scratch.session;
        session.create_account(PASSWORD, None, None).unwrap();
        let file = session.dir.join("bitwarden.json");
        let import = |sites: &[&str]| {
            let uris: Vec<_> = sites
                .iter()
                .map(|site| serde_json::json!({"uri": site}))
                .collect();
            let login = serde_json::json!({"username": "nina", "password": "p", "uris": uris});
            let items = serde_json::json!([{"type": 1, "name": "Shop", "login": login}]);
            std::fs::write(&file, serde_json::json!({"items": items}).to_string()).unwrap();
            let preview = session.import_read(&file).unwrap();
            let target = session.snapshot().unwrap().vaults[0].id.clone();
            assert_eq!(session.import_apply(&target).unwrap(), preview.total);
            (preview.total, preview.duplicates)
        };
        let both = ["https://a.example", "https://b.example"];
        assert_eq!(import(&both[..1]), (1, 0));
        assert_eq!(import(&both), (1, 0));
        assert_eq!(import(&both), (0, 1));
        let items = session.snapshot().unwrap().items;
        assert_eq!(items.len(), 2);
        for item in items {
            assert_eq!(session.detail(item.handle).unwrap().versions, 1);
        }
    }

    #[test]
    fn a_file_imported_by_an_older_version_adds_nothing() {
        let scratch = Scratch::new("import-older");
        let session = &scratch.session;
        session.create_account(PASSWORD, None, None).unwrap();
        let names = || {
            let handle = session.snapshot().unwrap().items[0].handle;
            let detail = session.detail(handle).unwrap();
            assert_eq!(detail.versions, 1);
            let fields = detail.fields.iter().filter(|field| field.kind == "url");
            fields.map(|field| field.name.clone()).collect::<Vec<_>>()
        };
        let file = session.dir.join("bitwarden.json");
        let uris = ["https://a.example", "https://b.example"];
        let login = serde_json::json!({
            "username": "nina",
            "password": "p",
            "uris": uris.map(|uri| serde_json::json!({"uri": uri})),
        });
        let items = serde_json::json!([{"type": 1, "name": "Shop", "login": login}]);
        std::fs::write(&file, serde_json::json!({"items": items}).to_string()).unwrap();
        session
            .with(|open| {
                let mut item = Item::new(ItemKind::Login, "Shop")?;
                item.push(Field::text("username", FieldKind::Text, "nina")?)?;
                item.push(Field::text("password", FieldKind::Hidden, "p")?)?;
                for uri in uris {
                    item.push(Field::text("url", FieldKind::Url, uri)?)?;
                }
                let personal = open.store.personal_vault();
                Ok(open.store.add_item(personal, item)?)
            })
            .unwrap();
        let preview = session.import_read(&file).unwrap();
        assert_eq!((preview.total, preview.duplicates), (0, 1));
        assert_eq!(names(), ["url", "url"]);
    }
}
