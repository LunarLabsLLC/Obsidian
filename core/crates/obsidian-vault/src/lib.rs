#![cfg_attr(all(test, target_arch = "wasm32"), allow(dead_code))]

mod backup;
mod cbor;
pub mod chunked;
mod commit;
mod error;
mod hlc;
mod id;
mod keys;
mod merge;
mod model;
mod passkey;
mod receipt;
mod registry;
pub mod relay;
mod security;
mod share_link;
mod store;

pub use backup::{
    BackupContents, BackupFile, BackupOpenError, BackupProtection, BackupUnlock, BackupVault,
    RestoreItem, RestoreOutcome, RestorePreview, RestoreReport, open_backup,
};
pub use error::VaultError;
pub use id::{
    AccountId, DeviceId, FORMAT_VERSION, ID_LEN, ItemId, RecordContext, StoreId, VaultId,
};
pub use keys::{
    MAX_PASSWORD_LEN, PasswordSlot, PasswordStrength, PasswordTarget, WRAP_LABEL, WrapContext,
    WrappedKey, normalize_password, password_strength,
};
pub use model::{
    ATTACHMENT_LABEL, Attachment, CHUNK_LEN, DeviceLabel, FieldTagger, Folder, MAX_ATTACHMENT_LEN,
    MAX_ATTACHMENTS, MAX_HISTORY, MAX_LIST_LEN, MAX_RECORD_LEN, MAX_VAULT_ITEMS, Record,
    RecordEdit, Revision, SEALED_CHUNK_LEN, Vault, VaultIcon, VaultKind, chunk_count, otp_item,
    sealed_len,
};
pub use obsidian_model::AttachmentId;
pub use obsidian_security::{Check, Dismissal};
pub use passkey::PasskeyEntry;
pub use receipt::{
    CounterDrift, JTI_LEN, MAX_RECEIPT_LEN, RECEIPT_LABEL, Receipt, Receipt as ServerReceipt,
    ReceiptVault, counter_drift,
};
pub use registry::{
    Hash, ListedDevice, MAX_ACTIVE_DEVICES, MAX_ENTRY_LEN, MAX_REGISTRY_BYTES,
    MAX_REGISTRY_ENTRIES, MAX_SIGN_UP_BYTES, MAX_VAULTS, SIGN_UP_RESERVED_ENTRIES, Via,
};
pub use security::{
    BreachCoverage, BreachFinding, BreachRequest, FlaggedItem, SecurityEntry, SecurityFinding,
    SecurityReport,
};
pub use share_link::{
    LeftOut, MAX_SEALED_SHARE_LEN, MAX_SHARE_CONTENT_LEN, MAX_SHARE_FILES_LEN,
    MIN_SHARE_PASSCODE_CHARS, SHARE_LINK_LABEL, SealedShare, ShareContent, ShareId, ShareKey,
    ShareLink, is_shareable, shared_copy,
};
pub use store::{
    AccountCredential, AnchorStamp, AnchorWarning, ByteStore, CheckedMasterPassword, Clock,
    DeviceNaming, EmergencyRelease, ForgottenOwner, FreshnessAnchor, ImportEntry, ImportTarget,
    MAX_EMERGENCY_PINS, MAX_ORG_PINS, MAX_RESEAL_ATTEMPTS, MAX_SERVICE_PIN_LEN, Monotonic,
    OrgRecoveryKeyTrust, OrgTrustError, OrgView, OwnerHandover, OwnerRestart, PendingEpoch,
    PendingIdentity, PreparedVault, Protection, ProvenCredential, RecoverySetter, ReleasedVault,
    ResealPlan, ResealSwap, RestartedOwner, Rotation, RotationPassword, RotationRecovery,
    RotationSeals, SavedOrg, SentMarks, ServicePin, ServiceReader, SignInBehind, SignInIdentity,
    SignInReplaced, StagedVault, SyncRecord, SyncRecordState, SyncScope, SyncSigner, SyncState,
    UnansweredPush, Unlock, UnlockMethods, VaultStore, sign_in_identity_device,
    sign_in_identity_epoch,
};
pub use store::{BreachConsent, BreachScan, BreachSchedule};

#[cfg(feature = "fuzzing")]
pub mod fuzzing {
    pub fn folder_round_trips(bytes: &[u8]) -> bool {
        match crate::Folder::from_cbor(bytes) {
            Ok(folder) => folder.to_cbor() == bytes,
            Err(_) => true,
        }
    }

    pub fn vault_meta_round_trips(bytes: &[u8]) -> bool {
        match crate::Vault::from_meta_cbor(crate::VaultKind::Personal, bytes) {
            Ok(vault) => vault.meta_to_cbor().as_slice() == bytes,
            Err(_) => true,
        }
    }

    pub fn decode_registry_entry(bytes: &[u8]) -> bool {
        crate::registry::Entry::from_cbor(bytes).is_ok_and(|entry| {
            assert_eq!(entry.to_cbor(), bytes);
            true
        })
    }

    pub fn decode_commit(bytes: &[u8]) -> bool {
        crate::commit::Commit::from_cbor(bytes).is_ok_and(|commit| {
            assert_eq!(commit.to_cbor(), bytes);
            true
        })
    }

    pub fn decode_backup_contents(bytes: &[u8]) -> bool {
        crate::BackupContents::from_cbor(bytes).is_ok()
    }

    pub fn decode_share_content(bytes: &[u8]) -> bool {
        crate::ShareContent::from_bytes(bytes).is_ok_and(|content| {
            assert_eq!(content.to_cbor().as_deref().map(Vec::as_slice), Ok(bytes));
            true
        })
    }

    pub fn preview_restore(bytes: &[u8]) -> bool {
        static STORE: std::sync::OnceLock<std::sync::Mutex<crate::VaultStore>> =
            std::sync::OnceLock::new();
        let Ok(contents) = crate::BackupContents::from_cbor(bytes) else {
            return false;
        };
        let store = STORE.get_or_init(|| std::sync::Mutex::new(seeded_store()));
        let store = store
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Ok(preview) = store.preview_restore(&contents) else {
            return false;
        };
        let report = preview.report();
        let backup_entries: usize = contents
            .vaults()
            .iter()
            .map(|vault| vault.items().len())
            .sum();
        assert_eq!(report.added + report.duplicates, report.items.len());
        assert!(report.items.len() <= backup_entries);
        assert_eq!(preview.planned_entries(), report.added);
        true
    }

    pub fn decode_slot(bytes: &[u8]) -> bool {
        let Some((selector, rest)) = bytes.split_first() else {
            return false;
        };
        match selector % 9 {
            0 => crate::PasswordSlot::from_cbor(rest).is_ok_and(|slot| {
                assert_eq!(slot.to_cbor(), rest);
                true
            }),
            1 => crate::WrappedKey::from_cbor(rest).is_ok_and(|wrapped| {
                assert_eq!(wrapped.to_cbor(), rest);
                true
            }),
            other => crate::store::decode_slot(other - 2, rest, &EchoKey),
        }
    }

    pub fn password_rules(bytes: &[u8]) -> bool {
        let strength = crate::password_strength(bytes);
        if bytes.len() > crate::MAX_PASSWORD_LEN {
            assert_eq!(strength, crate::PasswordStrength::Weak);
        }
        let normalized = crate::normalize_password(bytes);
        if std::str::from_utf8(bytes).is_ok() {
            assert_eq!(*crate::normalize_password(&normalized), *normalized);
        } else {
            assert_eq!(normalized.as_slice(), bytes);
        }
        strength != crate::PasswordStrength::Weak
    }

    pub fn unlock_mutated_store(bytes: &[u8]) -> bool {
        static TEMPLATE: std::sync::OnceLock<Template> = std::sync::OnceLock::new();
        let template = TEMPLATE.get_or_init(Template::new);
        let [first, second, mode, payload @ ..] = bytes else {
            return false;
        };
        let (table, rowid, column) = &template.cells
            [usize::from(u16::from_le_bytes([*first, *second])) % template.cells.len()];
        let case = template.directory.join("case.sqlite");
        crate::store::remove_store_files(&case);
        std::fs::copy(&template.path, &case).expect("fuzz copy");
        {
            let connection = rusqlite::Connection::open(&case).expect("fuzz open");
            let _ = connection.execute_batch("PRAGMA writable_schema = ON");
            let update = format!("UPDATE {table} SET {column} = ?1 WHERE rowid = ?2");
            let _ = match mode % 3 {
                0 => connection.execute(&update, rusqlite::params![payload, rowid]),
                1 => {
                    let current: Option<Vec<u8>> = connection
                        .query_row(
                            &format!("SELECT CAST({column} AS BLOB) FROM {table} WHERE rowid = ?1"),
                            [rowid],
                            |row| row.get(0),
                        )
                        .ok();
                    let mut flipped = current.unwrap_or_default();
                    for (byte, mask) in flipped.iter_mut().zip(payload.iter().cycle()) {
                        *byte ^= mask;
                    }
                    connection.execute(&update, rusqlite::params![flipped, rowid])
                }
                _ => connection.execute(&format!("DELETE FROM {table} WHERE rowid = ?1"), [rowid]),
            };
        }
        let Ok(store) = crate::VaultStore::unlock(&case, crate::Unlock::Device(&template.key))
        else {
            return false;
        };
        for (vault, _) in store.vaults() {
            for (_, record) in store.items(vault).unwrap_or_default() {
                let _ = record.otp().map(|otp| otp.to_uri());
                for revision in record.history() {
                    let _ = revision.item();
                }
            }
            let _ = store.folders(vault);
        }
        true
    }

    struct EchoKey;

    impl obsidian_crypto::DeviceWrappingKey for EchoKey {
        fn kind(&self) -> obsidian_crypto::DeviceKeyKind {
            obsidian_crypto::DeviceKeyKind::Wrapping
        }

        fn wrap(&self, _: &[u8], key: &[u8]) -> Result<Vec<u8>, obsidian_crypto::CryptoError> {
            Ok(key.to_vec())
        }

        fn unwrap(
            &self,
            _: &[u8],
            wrapped: &[u8],
        ) -> Result<zeroize::Zeroizing<Vec<u8>>, obsidian_crypto::CryptoError> {
            Ok(zeroize::Zeroizing::new(wrapped.to_vec()))
        }
    }

    struct FixedKey(obsidian_crypto::SubKey);

    impl obsidian_crypto::DeviceWrappingKey for FixedKey {
        fn kind(&self) -> obsidian_crypto::DeviceKeyKind {
            obsidian_crypto::DeviceKeyKind::Wrapping
        }

        fn wrap(&self, aad: &[u8], key: &[u8]) -> Result<Vec<u8>, obsidian_crypto::CryptoError> {
            let nonce = obsidian_crypto::Nonce::generate()?;
            let mut wrapped = nonce.as_bytes().to_vec();
            wrapped.extend(obsidian_crypto::encrypt(&self.0, &nonce, aad, key)?);
            Ok(wrapped)
        }

        fn unwrap(
            &self,
            aad: &[u8],
            wrapped: &[u8],
        ) -> Result<zeroize::Zeroizing<Vec<u8>>, obsidian_crypto::CryptoError> {
            let (nonce, ciphertext) = wrapped
                .split_first_chunk::<{ obsidian_crypto::NONCE_LEN }>()
                .ok_or(obsidian_crypto::CryptoError::DeviceKey)?;
            let plaintext = obsidian_crypto::decrypt(
                &self.0,
                &obsidian_crypto::Nonce::from_bytes(*nonce),
                aad,
                ciphertext,
            )?;
            Ok(zeroize::Zeroizing::new(plaintext.as_bytes().to_vec()))
        }
    }

    struct Template {
        directory: std::path::PathBuf,
        path: std::path::PathBuf,
        key: FixedKey,
        cells: Vec<(&'static str, i64, &'static str)>,
    }

    impl Template {
        fn new() -> Self {
            let directory =
                std::env::temp_dir().join(format!("obsidian-fuzz-unlock-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&directory);
            std::fs::create_dir_all(&directory).expect("fuzz directory");
            let path = directory.join("template.sqlite");
            let key = FixedKey(
                obsidian_crypto::SymmetricKey::from_bytes([7; 32])
                    .derive(obsidian_crypto::Purpose::KeyWrap),
            );
            let mut store = crate::VaultStore::create(&path, crate::Protection::Device(&key))
                .expect("fuzz store");
            store.create_recovery_key().expect("fuzz recovery key");
            let personal = store.personal_vault();
            let work = store.create_vault("Work").expect("fuzz vault");
            let folder = store
                .create_folder(personal, "Clients", None)
                .expect("fuzz folder");
            for (vault, uri) in [
                (
                    personal,
                    "otpauth://totp/GitHub:luna?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub",
                ),
                (
                    work,
                    "otpauth://hotp/Bank:luna?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Bank&counter=3",
                ),
            ] {
                let otp = obsidian_otp::OtpUri::parse(uri).expect("fuzz otp");
                if let Ok(item) = store.add_item(vault, crate::otp_item(&otp).expect("fuzz item"))
                    && vault == personal
                {
                    let _ =
                        store.edit_item(personal, item, crate::RecordEdit::Folder(Some(folder)));
                }
            }
            let gone = obsidian_otp::OtpUri::parse(
                "otpauth://totp/Gone:luna?secret=KRSXG5CTMVRXEZLUKRSXG5CTMVRXEZLU&issuer=Gone",
            )
            .expect("fuzz otp");
            if let Ok(item) = store.add_item(personal, crate::otp_item(&gone).expect("fuzz item")) {
                let _ = store.trash_item(personal, item);
                let _ = store.delete_forever(personal, item);
            }
            let replacement = obsidian_crypto::RecoveryKey::generate().expect("fuzz recovery key");
            store
                .rotate_keys(crate::Rotation {
                    recovery: crate::RotationRecovery::Replace(&replacement),
                    device_key: Some(&key),
                    password: None,
                })
                .expect("fuzz rotation");
            drop(store);
            let connection = rusqlite::Connection::open(&path).expect("fuzz template");
            let mut cells = Vec::new();
            for (table, columns) in [
                ("slots", &["name", "data"][..]),
                ("registry", &["seq", "entry"][..]),
                ("commits", &["vault_id", "seq", "data"][..]),
                (
                    "records",
                    &["vault_id", "item_id", "version", "wrapped_key", "envelope"][..],
                ),
                ("tombstones", &["vault_id", "item_id", "version"][..]),
                (
                    "sqlite_schema",
                    &["type", "name", "tbl_name", "rootpage", "sql"][..],
                ),
            ] {
                let rowids: Vec<i64> = connection
                    .prepare(&format!("SELECT rowid FROM {table} ORDER BY rowid"))
                    .and_then(|mut statement| {
                        statement
                            .query_map([], |row| row.get(0))?
                            .collect::<Result<_, _>>()
                    })
                    .expect("fuzz rows");
                for rowid in rowids {
                    for column in columns {
                        cells.push((table, rowid, *column));
                    }
                }
            }
            Self {
                directory,
                path,
                key,
                cells,
            }
        }
    }

    fn seeded_store() -> crate::VaultStore {
        let directory =
            std::env::temp_dir().join(format!("obsidian-fuzz-restore-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("fuzz directory");
        let mut store = crate::VaultStore::create(
            &directory.join("vault.sqlite"),
            crate::Protection::Password(
                b"fuzzing store password",
                obsidian_crypto::Argon2Profile::Constrained,
            ),
        )
        .expect("fuzz store");
        let personal = store.personal_vault();
        let folder = store
            .create_folder(personal, "Work", None)
            .expect("fuzz folder");
        let otp = obsidian_otp::OtpUri::parse(
            "otpauth://totp/GitHub:luna?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub",
        )
        .expect("fuzz otp");
        if let Ok(item) = store.add_item(personal, crate::otp_item(&otp).expect("fuzz item")) {
            let _ = store.edit_item(personal, item, crate::RecordEdit::Folder(Some(folder)));
            let _ = store.trash_item(personal, item);
        }
        let _ = std::fs::remove_dir_all(&directory);
        store
    }
}

#[cfg(test)]
mod tests {
    use crate::VaultError;

    pub(crate) fn error_name(error: VaultError) -> &'static str {
        match error {
            VaultError::TooLarge => "too_large",
            VaultError::Malformed => "malformed",
            VaultError::NonCanonical => "non_canonical",
            VaultError::UnsupportedVersion => "unsupported_version",
            VaultError::UnsupportedSuite => "unsupported_suite",
            VaultError::InvalidField => "invalid_field",
            VaultError::Downgrade => "downgrade",
            VaultError::Rollback => "rollback",
            VaultError::Fork => "fork",
            VaultError::RetirementBelowPin => "retirement_below_pin",
            VaultError::Tampered => "tampered",
            VaultError::UnknownSigner => "unknown_signer",
            VaultError::Crypto(_) => "crypto",
            other => panic!("unexpected error {other}"),
        }
    }
}
