use std::collections::{BTreeMap, HashSet};

use obsidian_import::{DuplicateKey, MAX_FILE_LEN, duplicate_key};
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

#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Preview {
    pub file: String,
    pub format: Option<String>,
    pub needs_password: bool,
    pub kinds: Vec<KindCount>,
    pub total: usize,
    pub duplicates: usize,
    pub skipped: usize,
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
                skipped: 0,
                warnings: 0,
            });
        }
        let import =
            obsidian_import::parse(&bytes, password.map(str::as_bytes)).map_err(import_error)?;
        let mut known: HashSet<DuplicateKey> = self.with(|open| {
            let mut known = HashSet::new();
            for (vault, _) in open.store.vaults() {
                for (_, record) in open.store.items(vault)? {
                    known.insert(duplicate_key(record.item()));
                }
            }
            Ok(known)
        })?;
        let mut kinds: BTreeMap<String, (usize, usize)> = BTreeMap::new();
        let (mut duplicates, mut warnings) = (0, 0);
        let mut entries = Vec::new();
        for imported in import.items {
            if !known.insert(duplicate_key(&imported.item)) {
                duplicates += 1;
                continue;
            }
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
            skipped: import.skipped.len(),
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
