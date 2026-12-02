use std::sync::Arc;

use obsidian_import::{Candidate, Format, SkipReason, Skipped, Warning};
use obsidian_otp::{Algorithm, OtpKind, OtpUri};
use obsidian_vault::{AddOutcome, Match, VaultError, VaultId, classify};
use zeroize::Zeroizing;

use super::{existing, hex, item, vault};
use crate::{
    EntryKind, ExistingEntry, ImportFailure, ObsidianError, ObsidianStore, OtpAlgorithm,
    SecretBytes,
};

pub(super) struct PendingImport {
    ticket: String,
    vault: VaultId,
    entries: Vec<Option<OtpUri>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ImportFormat {
    BitwardenJson,
    BitwardenPasswordProtectedJson,
    BitwardenCsv,
    BitwardenAuthenticatorJson,
    BitwardenAuthenticatorCsv,
    ProtonAuthenticatorJson,
    ProtonAuthenticatorEncryptedJson,
    ProtonPassZip,
    ProtonPassJson,
    ProtonPassCsv,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ImportWarning {
    HotpCounterMayBeBehind,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ImportMatch {
    New,
    Duplicate { existing: ExistingEntry },
    DuplicateInFile { index: u32 },
    PossibleSeedSwap { existing: Vec<ExistingEntry> },
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ImportCandidate {
    pub index: u32,
    pub issuer: Option<String>,
    pub label: String,
    pub source_name: Option<String>,
    pub kind: EntryKind,
    pub algorithm: OtpAlgorithm,
    pub digits: u8,
    pub warnings: Vec<ImportWarning>,
    pub matched: ImportMatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ImportSkipReason {
    SteamUnsupported,
    InvalidOtp,
    MissingName,
    InTrash,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ImportSkipped {
    pub source_name: Option<String>,
    pub reason: ImportSkipReason,
}

#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ImportPreview {
    pub ticket: String,
    pub vault_id: String,
    pub format: ImportFormat,
    pub candidates: Vec<ImportCandidate>,
    pub skipped: Vec<ImportSkipped>,
    pub without_otp: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct ImportSummary {
    pub added: u32,
    pub duplicates: u32,
}

#[uniffi::export(with_foreign)]
pub trait ImportProgress: Send + Sync {
    fn advanced(&self, done: u32, total: u32);
}

#[uniffi::export]
impl ObsidianStore {
    pub fn preview_import(
        &self,
        vault_id: String,
        file: Vec<u8>,
        password: Option<SecretBytes>,
    ) -> Result<ImportPreview, ObsidianError> {
        let file = Zeroizing::new(file);
        let target = vault(&vault_id)?;
        self.with_released(|session| {
            session.store.vault(target).ok_or(ObsidianError::NotFound)?;
            let import = obsidian_import::parse(&file, password.as_ref().map(SecretBytes::bytes))?;
            let ticket = hex(&obsidian_crypto::random_bytes::<16>()?);
            let mut candidates = Vec::with_capacity(import.candidates.len());
            for (index, candidate) in import.candidates.iter().enumerate() {
                let found = session.store.match_entry(target, &candidate.otp)?;
                let matched = match (found, in_file(&import.candidates[..index], &candidate.otp)) {
                    (Some(AddOutcome::Duplicate(found)), _) => ImportMatch::Duplicate {
                        existing: existing(found),
                    },
                    (_, Some(first)) => ImportMatch::DuplicateInFile { index: first },
                    (Some(AddOutcome::PossibleSeedSwap(found)), None) => {
                        ImportMatch::PossibleSeedSwap {
                            existing: found.into_iter().map(existing).collect(),
                        }
                    }
                    _ => ImportMatch::New,
                };
                candidates.push(view(index, candidate, matched));
            }
            session.pending_import = Some(PendingImport {
                ticket: ticket.clone(),
                vault: target,
                entries: import
                    .candidates
                    .into_iter()
                    .map(|candidate| Some(candidate.otp))
                    .collect(),
            });
            Ok(ImportPreview {
                ticket,
                vault_id,
                format: format(import.format),
                candidates,
                skipped: import.skipped.iter().map(skipped).collect(),
                without_otp: import.without_otp,
            })
        })
    }

    pub fn discard_import(&self, ticket: String) -> Result<(), ObsidianError> {
        self.with(|session| {
            session
                .pending_import
                .take_if(|pending| pending.ticket == ticket);
            Ok(())
        })
    }

    pub fn apply_import(
        &self,
        ticket: String,
        selected: Vec<u32>,
        folder_id: Option<String>,
        progress: Option<Arc<dyn ImportProgress>>,
    ) -> Result<ImportSummary, ObsidianError> {
        self.with_released_write(|session| {
            let folder = folder_id.as_deref().map(item).transpose()?;
            let Some(mut pending) = session
                .pending_import
                .take_if(|pending| pending.ticket == ticket)
            else {
                return Err(ObsidianError::NoPendingImport);
            };
            if selected
                .iter()
                .any(|&index| index as usize >= pending.entries.len())
            {
                session.pending_import = Some(pending);
                return Err(ObsidianError::InvalidInput);
            }
            if let Some(folder) = folder {
                let exists = session
                    .store
                    .folders(pending.vault)?
                    .iter()
                    .any(|(id, _)| *id == folder);
                if !exists {
                    session.pending_import = Some(pending);
                    return Err(ObsidianError::NotFound);
                }
            }
            let otps: Vec<OtpUri> = selected
                .into_iter()
                .filter_map(|index| pending.entries[index as usize].take())
                .collect();
            let outcomes = session
                .store
                .import_entries(pending.vault, otps, folder, &mut |done, total| {
                    if let Some(progress) = &progress {
                        progress.advanced(done as u32, total as u32);
                    }
                })
                .map_err(|error| match error {
                    VaultError::TooLarge => ObsidianError::Import {
                        reason: ImportFailure::TooLarge,
                    },
                    other => other.into(),
                })?;
            let added = outcomes
                .iter()
                .filter(|outcome| matches!(outcome, AddOutcome::Added(_)))
                .count() as u32;
            Ok(ImportSummary {
                added,
                duplicates: outcomes.len() as u32 - added,
            })
        })
    }
}

fn in_file(earlier: &[Candidate], otp: &OtpUri) -> Option<u32> {
    earlier
        .iter()
        .position(|candidate| classify(&candidate.otp, otp) == Match::Duplicate)
        .map(|index| index as u32)
}

fn view(index: usize, candidate: &Candidate, matched: ImportMatch) -> ImportCandidate {
    let otp = &candidate.otp;
    ImportCandidate {
        index: index as u32,
        issuer: otp.issuer().map(str::to_owned),
        label: otp.account().to_owned(),
        source_name: candidate.source_name.clone(),
        kind: match otp.kind() {
            OtpKind::Totp { period } => EntryKind::Totp {
                period_seconds: period.seconds(),
            },
            OtpKind::Hotp { counter } => EntryKind::Hotp { counter },
        },
        algorithm: match otp.algorithm() {
            Algorithm::Sha1 => OtpAlgorithm::Sha1,
            Algorithm::Sha256 => OtpAlgorithm::Sha256,
            Algorithm::Sha512 => OtpAlgorithm::Sha512,
        },
        digits: otp.digits().get(),
        warnings: candidate
            .warnings
            .iter()
            .map(|warning| match warning {
                Warning::HotpCounterMayBeBehind => ImportWarning::HotpCounterMayBeBehind,
            })
            .collect(),
        matched,
    }
}

fn skipped(skipped: &Skipped) -> ImportSkipped {
    ImportSkipped {
        source_name: skipped.source_name.clone(),
        reason: match skipped.reason {
            SkipReason::SteamUnsupported => ImportSkipReason::SteamUnsupported,
            SkipReason::InvalidOtp(_) => ImportSkipReason::InvalidOtp,
            SkipReason::MissingName => ImportSkipReason::MissingName,
            SkipReason::InTrash => ImportSkipReason::InTrash,
        },
    }
}

fn format(format: Format) -> ImportFormat {
    match format {
        Format::BitwardenJson => ImportFormat::BitwardenJson,
        Format::BitwardenPasswordProtectedJson => ImportFormat::BitwardenPasswordProtectedJson,
        Format::BitwardenCsv => ImportFormat::BitwardenCsv,
        Format::BitwardenAuthenticatorJson => ImportFormat::BitwardenAuthenticatorJson,
        Format::BitwardenAuthenticatorCsv => ImportFormat::BitwardenAuthenticatorCsv,
        Format::ProtonAuthenticatorJson => ImportFormat::ProtonAuthenticatorJson,
        Format::ProtonAuthenticatorEncryptedJson => ImportFormat::ProtonAuthenticatorEncryptedJson,
        Format::ProtonPassZip => ImportFormat::ProtonPassZip,
        Format::ProtonPassJson => ImportFormat::ProtonPassJson,
        Format::ProtonPassCsv => ImportFormat::ProtonPassCsv,
    }
}
