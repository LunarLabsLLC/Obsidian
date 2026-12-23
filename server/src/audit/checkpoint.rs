use data_encoding::HEXLOWER;
use obsidian_crypto::{
    KEY_LEN, PUBLIC_KEY_LEN, SIGNATURE_LEN, Signature, SignatureAlgorithm, SigningKey, VerifyingKey,
};
use obsidian_sync::cbor::{decode_canonical, encode};
use serde::{Deserialize, Serialize};
use serde_bytes::ByteArray;
use sqlx::AnyPool;

use super::retention::log_start;
use super::{
    ChainEntry, ChainError, FormatGuard, GENESIS_HASH, HashFormat, StartCheck, VerifiedLog,
    verified_log,
};
use crate::state::now_secs;
use crate::store::sync::{int, uint};

pub const AUDIT_CHECKPOINT_LABEL: &str = "obsidian/v1/audit-checkpoint";
pub const AUDIT_CHECKPOINT_VERSION: u64 = 1;
pub const MAX_CHECKPOINT_LEN: usize = 1024;
const AUDIT_ID_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CheckpointError {
    #[error("audit ledger database query failed")]
    Database,
    #[error("audit log entry {0} does not continue the chain")]
    BrokenChain(i64),
    #[error(
        "older audit log entries were removed; the checkpoint key and the retention days are \
         needed to check the rest"
    )]
    StartUnchecked,
    #[error("audit log entries up to {0} are gone without a valid signed checkpoint")]
    StartUnproven(i64),
    #[error("audit log entries up to {0} were removed before the retention limit")]
    StartTooRecent(i64),
    #[error("unsupported audit checkpoint version {0}")]
    UnsupportedVersion(u64),
    #[error("unsupported audit checkpoint signature algorithm")]
    UnsupportedAlgorithm,
    #[error("malformed audit checkpoint")]
    Malformed,
    #[error("audit checkpoint signer does not match expected key")]
    SignerMismatch,
    #[error("invalid audit checkpoint signature")]
    InvalidSignature,
    #[error("invalid audit checkpoint state")]
    InvalidState,
    #[error("malformed audit export at line {0}")]
    MalformedExport(u64),
    #[error("audit export entry {0} does not continue the chain")]
    BrokenExportChain(i64),
    #[error("audit checkpoint does not match export")]
    ExportMismatch,
    #[error("audit checkpoint rolled back from sequence {previous_seq} to {current_seq}")]
    Rollback { previous_seq: u64, current_seq: u64 },
    #[error("audit checkpoint forked at sequence {seq}")]
    Fork { seq: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditCheckpoint {
    pub version: u64,
    pub signer: [u8; PUBLIC_KEY_LEN],
    pub seq: u64,
    pub hash: [u8; KEY_LEN],
    pub row_count: u64,
    pub issued_at: u64,
    pub signature: [u8; SIGNATURE_LEN],
}

impl From<ChainError> for CheckpointError {
    fn from(error: ChainError) -> Self {
        match error {
            ChainError::Database(_) => Self::Database,
            ChainError::Broken(seq) => Self::BrokenChain(seq),
            ChainError::StartUnchecked => Self::StartUnchecked,
            ChainError::StartUnproven(seq) => Self::StartUnproven(seq),
            ChainError::StartTooRecent(seq) => Self::StartTooRecent(seq),
        }
    }
}

pub struct ExportStart {
    pub checkpoint: AuditCheckpoint,
    pub min_age_secs: u64,
}

pub async fn create_checkpoint(
    db: &AnyPool,
    signing_key: &SigningKey,
    check: Option<&StartCheck>,
) -> Result<AuditCheckpoint, CheckpointError> {
    create_checkpoint_at(db, signing_key, check, now_secs()).await
}

pub async fn create_checkpoint_at(
    db: &AnyPool,
    signing_key: &SigningKey,
    check: Option<&StartCheck>,
    issued_at: u64,
) -> Result<AuditCheckpoint, CheckpointError> {
    sign_log(
        &verified_log(db, check, issued_at).await?,
        signing_key,
        issued_at,
    )
}

pub async fn record_checkpoint_at(
    db: &AnyPool,
    signing_key: &SigningKey,
    check: Option<&StartCheck>,
    issued_at: u64,
) -> Result<AuditCheckpoint, CheckpointError> {
    let log = verified_log(db, check, issued_at).await?;
    let checkpoint = sign_log(&log, signing_key, issued_at)?;
    let latest: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT checkpoint FROM audit_checkpoints ORDER BY seq DESC LIMIT 1")
            .fetch_optional(db)
            .await
            .map_err(|_| CheckpointError::Database)?;
    if let Some(latest) = latest {
        let latest = AuditCheckpoint::from_cbor(&latest)?;
        checkpoint.verify_continuity(&latest, &signing_key.verifying_key())?;
        if checkpoint.seq == latest.seq {
            return Ok(checkpoint);
        }
        let covered = match &log.start {
            Some(start) if start.seq == latest.seq => start.hash == latest.hash,
            _ => log
                .rows
                .iter()
                .any(|row| uint(row.seq) == latest.seq && row.hash == latest.hash),
        };
        if !covered {
            return Err(CheckpointError::Fork { seq: latest.seq });
        }
    }
    if checkpoint.seq > 0 {
        sqlx::query("INSERT INTO audit_checkpoints (seq, checkpoint) VALUES ($1, $2)")
            .bind(int(checkpoint.seq))
            .bind(checkpoint.to_cbor())
            .execute(db)
            .await
            .map_err(|_| CheckpointError::Database)?;
    }
    Ok(checkpoint)
}

pub async fn export_start(
    db: &AnyPool,
    check: Option<&StartCheck>,
) -> Result<Option<AuditCheckpoint>, ChainError> {
    let mut connection = db.acquire().await?;
    log_start(&mut connection, check, now_secs()).await
}

fn sign_log(
    log: &VerifiedLog,
    signing_key: &SigningKey,
    issued_at: u64,
) -> Result<AuditCheckpoint, CheckpointError> {
    let removed = log.start.as_ref().map_or(0, |start| start.row_count);
    let row_count = u64::try_from(log.rows.len())
        .ok()
        .and_then(|kept| kept.checked_add(removed))
        .ok_or(CheckpointError::InvalidState)?;
    let (seq, hash) = match log.rows.last() {
        Some(row) => {
            let seq = u64::try_from(row.seq).map_err(|_| CheckpointError::InvalidState)?;
            let hash = <[u8; KEY_LEN]>::try_from(row.hash.as_slice())
                .map_err(|_| CheckpointError::InvalidState)?;
            (seq, hash)
        }
        None => (0, GENESIS_HASH),
    };
    AuditCheckpoint::sign(signing_key, seq, hash, row_count, issued_at)
}

impl AuditCheckpoint {
    fn sign(
        signing_key: &SigningKey,
        seq: u64,
        hash: [u8; KEY_LEN],
        row_count: u64,
        issued_at: u64,
    ) -> Result<Self, CheckpointError> {
        check_state(seq, &hash, row_count)?;
        let mut checkpoint = Self {
            version: AUDIT_CHECKPOINT_VERSION,
            signer: signing_key.verifying_key().to_bytes(),
            seq,
            hash,
            row_count,
            issued_at,
            signature: [0; SIGNATURE_LEN],
        };
        let signature = signing_key.sign(&checkpoint.signing_message());
        checkpoint.signature = signature.to_bytes();
        Ok(checkpoint)
    }

    pub fn signing_message(&self) -> Vec<u8> {
        let mut message = AUDIT_CHECKPOINT_LABEL.as_bytes().to_vec();
        message.extend_from_slice(&encode(&self.wire(false)));
        message
    }

    pub fn to_cbor(&self) -> Vec<u8> {
        encode(&self.wire(true))
    }

    pub fn from_cbor(bytes: &[u8]) -> Result<Self, CheckpointError> {
        let wire: WireCheckpoint =
            decode_canonical(bytes, MAX_CHECKPOINT_LEN).map_err(|_| CheckpointError::Malformed)?;
        if wire.v != AUDIT_CHECKPOINT_VERSION {
            return Err(CheckpointError::UnsupportedVersion(wire.v));
        }
        SignatureAlgorithm::from_id(wire.sig_alg).ok_or(CheckpointError::UnsupportedAlgorithm)?;
        let signature = wire.sig.ok_or(CheckpointError::Malformed)?.into_array();
        Ok(Self {
            version: wire.v,
            signer: wire.signer.into_array(),
            seq: wire.seq,
            hash: wire.hash.into_array(),
            row_count: wire.row_count,
            issued_at: wire.issued_at,
            signature,
        })
    }

    pub fn to_json(&self) -> Vec<u8> {
        serde_json::to_vec(&JsonCheckpoint {
            version: self.version,
            sig_alg: SignatureAlgorithm::Ed25519.id(),
            signer: HEXLOWER.encode(&self.signer),
            seq: self.seq,
            hash: HEXLOWER.encode(&self.hash),
            row_count: self.row_count,
            issued_at: self.issued_at,
            signature: HEXLOWER.encode(&self.signature),
        })
        .expect("serializing checkpoint JSON into a Vec cannot fail")
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, CheckpointError> {
        if bytes.len() > MAX_CHECKPOINT_LEN {
            return Err(CheckpointError::Malformed);
        }
        let wire: JsonCheckpoint =
            serde_json::from_slice(bytes).map_err(|_| CheckpointError::Malformed)?;
        if wire.version != AUDIT_CHECKPOINT_VERSION {
            return Err(CheckpointError::UnsupportedVersion(wire.version));
        }
        SignatureAlgorithm::from_id(wire.sig_alg).ok_or(CheckpointError::UnsupportedAlgorithm)?;
        Ok(Self {
            version: wire.version,
            signer: decode_hex_array(&wire.signer).ok_or(CheckpointError::Malformed)?,
            seq: wire.seq,
            hash: decode_hex_array(&wire.hash).ok_or(CheckpointError::Malformed)?,
            row_count: wire.row_count,
            issued_at: wire.issued_at,
            signature: decode_hex_array(&wire.signature).ok_or(CheckpointError::Malformed)?,
        })
    }

    pub fn verify(&self, expected_key: &VerifyingKey) -> Result<(), CheckpointError> {
        if self.version != AUDIT_CHECKPOINT_VERSION {
            return Err(CheckpointError::UnsupportedVersion(self.version));
        }
        if self.signer != expected_key.to_bytes() {
            return Err(CheckpointError::SignerMismatch);
        }
        expected_key
            .verify(
                &self.signing_message(),
                &Signature::from_bytes(self.signature),
            )
            .map_err(|_| CheckpointError::InvalidSignature)?;
        check_state(self.seq, &self.hash, self.row_count)
    }

    pub fn verify_against_export(
        &self,
        expected_key: &VerifyingKey,
        export_jsonl: &[u8],
        start: Option<&ExportStart>,
    ) -> Result<(), CheckpointError> {
        self.verify(expected_key)?;
        self.match_export(expected_key, export_jsonl, start, None)
            .map(drop)
    }

    fn match_export(
        &self,
        expected_key: &VerifyingKey,
        export_jsonl: &[u8],
        start: Option<&ExportStart>,
        target_seq: Option<u64>,
    ) -> Result<ExportSummary, CheckpointError> {
        if let Some(ExportStart {
            checkpoint,
            min_age_secs,
        }) = start
        {
            self.verify_continuity(checkpoint, expected_key)?;
            if checkpoint.issued_at.saturating_add(*min_age_secs) > self.issued_at {
                return Err(CheckpointError::StartTooRecent(int(checkpoint.seq)));
            }
        }
        let summary = verify_export_chain(
            export_jsonl,
            start.map(|start| &start.checkpoint),
            target_seq,
        )?;
        if self.seq != summary.last_seq
            || self.hash != summary.last_hash
            || self.row_count != summary.row_count
        {
            return Err(CheckpointError::ExportMismatch);
        }
        Ok(summary)
    }

    pub fn verify_continuity(
        &self,
        previous: &Self,
        expected_key: &VerifyingKey,
    ) -> Result<(), CheckpointError> {
        previous.verify(expected_key)?;
        self.verify(expected_key)?;
        if self.seq < previous.seq {
            return Err(CheckpointError::Rollback {
                previous_seq: previous.seq,
                current_seq: self.seq,
            });
        }
        if self.seq == previous.seq {
            if self.hash != previous.hash || self.row_count != previous.row_count {
                return Err(CheckpointError::Fork { seq: self.seq });
            }
            return Ok(());
        }
        if self.row_count < previous.row_count {
            return Err(CheckpointError::Rollback {
                previous_seq: previous.seq,
                current_seq: self.seq,
            });
        }
        let seq_delta = self.seq - previous.seq;
        let row_delta = self.row_count - previous.row_count;
        if row_delta > seq_delta || self.hash == previous.hash {
            return Err(CheckpointError::Fork { seq: self.seq });
        }
        Ok(())
    }

    pub fn verify_export_continuity(
        &self,
        previous: &Self,
        expected_key: &VerifyingKey,
        export_jsonl: &[u8],
        start: Option<&ExportStart>,
    ) -> Result<(), CheckpointError> {
        self.verify_continuity(previous, expected_key)?;
        let summary = self.match_export(expected_key, export_jsonl, start, Some(previous.seq))?;
        match start {
            Some(start) if previous.seq <= start.checkpoint.seq => {
                start.checkpoint.verify_continuity(previous, expected_key)
            }
            _ if previous.seq > 0 && summary.target_hash != Some(previous.hash) => {
                Err(CheckpointError::Fork { seq: previous.seq })
            }
            _ => Ok(()),
        }
    }

    fn wire(&self, signed: bool) -> WireCheckpoint {
        WireCheckpoint {
            v: self.version,
            seq: self.seq,
            sig: signed.then(|| ByteArray::new(self.signature)),
            hash: ByteArray::new(self.hash),
            signer: ByteArray::new(self.signer),
            sig_alg: SignatureAlgorithm::Ed25519.id(),
            issued_at: self.issued_at,
            row_count: self.row_count,
        }
    }
}

fn check_state(seq: u64, hash: &[u8; KEY_LEN], row_count: u64) -> Result<(), CheckpointError> {
    if (seq == 0 && (row_count != 0 || hash != &GENESIS_HASH))
        || (seq > 0 && (row_count == 0 || row_count > seq))
    {
        return Err(CheckpointError::InvalidState);
    }
    Ok(())
}

struct ExportSummary {
    last_seq: u64,
    last_hash: [u8; KEY_LEN],
    row_count: u64,
    target_hash: Option<[u8; KEY_LEN]>,
}

fn verify_export_chain(
    export_jsonl: &[u8],
    start: Option<&AuditCheckpoint>,
    target_seq: Option<u64>,
) -> Result<ExportSummary, CheckpointError> {
    let (start_seq, start_hash, removed) = start.map_or((0, GENESIS_HASH, 0), |start| {
        (start.seq, start.hash, start.row_count)
    });
    if export_jsonl.is_empty() {
        return Ok(ExportSummary {
            last_seq: start_seq,
            last_hash: start_hash,
            row_count: removed,
            target_hash: None,
        });
    }
    let Some(body) = export_jsonl.strip_suffix(b"\n") else {
        let line = u64::try_from(export_jsonl.iter().filter(|&&b| b == b'\n').count() + 1)
            .unwrap_or(u64::MAX);
        return Err(CheckpointError::MalformedExport(line));
    };
    let mut expected_prev = start_hash;
    let mut expected_seq = int(start_seq.saturating_add(1));
    let mut last_seq = start_seq;
    let mut row_count = removed;
    let mut target_hash = None;
    let mut formats = FormatGuard::new();
    for (index, raw_line) in body.split(|&byte| byte == b'\n').enumerate() {
        let line_number = u64::try_from(index + 1).unwrap_or(u64::MAX);
        if raw_line.is_empty() {
            return Err(CheckpointError::MalformedExport(line_number));
        }
        let row: ExportRow = serde_json::from_slice(raw_line)
            .map_err(|_| CheckpointError::MalformedExport(line_number))?;
        let malformed = CheckpointError::MalformedExport(line_number);
        let format = match row.format {
            None => HashFormat::Legacy,
            Some(id) => HashFormat::from_id(id)
                .filter(|format| *format != HashFormat::Legacy)
                .ok_or(malformed)?,
        };
        if format == HashFormat::Legacy
            && (row.org_id.is_some() || row.subject_account_id.is_some())
        {
            return Err(malformed);
        }
        if !formats.admit(format) {
            return Err(CheckpointError::BrokenExportChain(row.seq));
        }
        let id = |hex: Option<&str>| match hex {
            Some(hex) => decode_hex_array::<AUDIT_ID_LEN>(hex)
                .map(Some)
                .ok_or(malformed),
            None => Ok(None),
        };
        let account = id(row.account_id.as_deref())?;
        let device = id(row.device_id.as_deref())?;
        let org = id(row.org_id.as_deref())?;
        let subject = id(row.subject_account_id.as_deref())?;
        let prev_hash: [u8; KEY_LEN] = decode_hex_array(&row.prev_hash)
            .ok_or(CheckpointError::MalformedExport(line_number))?;
        let hash: [u8; KEY_LEN] =
            decode_hex_array(&row.hash).ok_or(CheckpointError::MalformedExport(line_number))?;
        let computed = ChainEntry {
            seq: row.seq,
            at: row.at,
            event: &row.event,
            account: account.as_ref().map(|bytes| bytes.as_slice()),
            device: device.as_ref().map(|bytes| bytes.as_slice()),
            org: org.as_ref().map(|bytes| bytes.as_slice()),
            subject: subject.as_ref().map(|bytes| bytes.as_slice()),
            prev_hash: &prev_hash,
        }
        .hash(format);
        if row.seq != expected_seq || prev_hash != expected_prev || computed != hash {
            return Err(CheckpointError::BrokenExportChain(row.seq));
        }
        let current_seq =
            u64::try_from(row.seq).map_err(|_| CheckpointError::BrokenExportChain(row.seq))?;
        if target_seq == Some(current_seq) {
            target_hash = Some(hash);
        }
        expected_prev = hash;
        last_seq = current_seq;
        row_count = row_count
            .checked_add(1)
            .ok_or(CheckpointError::InvalidState)?;
        expected_seq = expected_seq
            .checked_add(1)
            .ok_or(CheckpointError::InvalidState)?;
    }
    Ok(ExportSummary {
        last_seq,
        last_hash: expected_prev,
        row_count,
        target_hash,
    })
}

fn decode_hex_array<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2 {
        return None;
    }
    let decoded = HEXLOWER.decode(value.as_bytes()).ok()?;
    decoded.try_into().ok()
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireCheckpoint {
    v: u64,
    seq: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    sig: Option<ByteArray<SIGNATURE_LEN>>,
    hash: ByteArray<KEY_LEN>,
    signer: ByteArray<PUBLIC_KEY_LEN>,
    sig_alg: u64,
    issued_at: u64,
    row_count: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JsonCheckpoint {
    version: u64,
    sig_alg: u64,
    signer: String,
    seq: u64,
    hash: String,
    row_count: u64,
    issued_at: u64,
    signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportRow {
    seq: i64,
    at: i64,
    event: String,
    account_id: Option<String>,
    device_id: Option<String>,
    prev_hash: String,
    hash: String,
    format: Option<i64>,
    org_id: Option<String>,
    subject_account_id: Option<String>,
}

#[cfg(test)]
mod tests {
    use obsidian_crypto::SymmetricKey;

    use super::*;

    fn signing_key(byte: u8) -> SigningKey {
        SigningKey::from_seed(SymmetricKey::from_bytes([byte; KEY_LEN]))
    }

    #[test]
    fn signing_message_is_domain_separated_and_canonical() {
        let key = signing_key(0x31);
        let first = AuditCheckpoint::sign(&key, 0, GENESIS_HASH, 0, 1_700_000_000).unwrap();
        let second = AuditCheckpoint::sign(&key, 0, GENESIS_HASH, 0, 1_700_000_000).unwrap();
        assert_eq!(first, second);
        assert_eq!(first.to_cbor(), second.to_cbor());
        assert_eq!(first.to_json(), second.to_json());
        let message = first.signing_message();
        assert!(message.starts_with(AUDIT_CHECKPOINT_LABEL.as_bytes()));
        let payload = &message[AUDIT_CHECKPOINT_LABEL.len()..];
        let decoded: WireCheckpoint = decode_canonical(payload, MAX_CHECKPOINT_LEN).unwrap();
        assert_eq!(decoded.v, AUDIT_CHECKPOINT_VERSION);
        assert_eq!(decoded.sig_alg, SignatureAlgorithm::Ed25519.id());
        assert!(decoded.sig.is_none());
        assert_eq!(decoded.seq, 0);
        assert_eq!(decoded.row_count, 0);
        assert_eq!(decoded.issued_at, 1_700_000_000);
        assert_eq!(decoded.hash.into_array(), GENESIS_HASH);
        assert_eq!(decoded.signer.into_array(), key.verifying_key().to_bytes());
    }

    #[test]
    fn state_invariants_refuse_impossible_combinations() {
        let key = signing_key(0x42);
        let vk = key.verifying_key();
        assert_eq!(
            AuditCheckpoint::sign(&key, 0, [1; KEY_LEN], 0, 10),
            Err(CheckpointError::InvalidState)
        );
        assert_eq!(
            AuditCheckpoint::sign(&key, 0, GENESIS_HASH, 1, 10),
            Err(CheckpointError::InvalidState)
        );
        assert_eq!(
            AuditCheckpoint::sign(&key, 1, [1; KEY_LEN], 0, 10),
            Err(CheckpointError::InvalidState)
        );
        assert_eq!(
            AuditCheckpoint::sign(&key, 2, [1; KEY_LEN], 3, 10),
            Err(CheckpointError::InvalidState)
        );

        let mut forged = AuditCheckpoint {
            version: AUDIT_CHECKPOINT_VERSION,
            signer: vk.to_bytes(),
            seq: 2,
            hash: [0xaa; KEY_LEN],
            row_count: 5,
            issued_at: 10,
            signature: [0; SIGNATURE_LEN],
        };
        forged.signature = key.sign(&forged.signing_message()).to_bytes();
        assert_eq!(forged.verify(&vk), Err(CheckpointError::InvalidState));
    }

    #[test]
    fn continuity_refuses_impossible_hash_or_count_transitions() {
        let key = signing_key(0x53);
        let vk = key.verifying_key();
        let cp1 = AuditCheckpoint::sign(&key, 3, [0x11; KEY_LEN], 3, 100).unwrap();
        let same_hash_advanced = AuditCheckpoint::sign(&key, 4, [0x11; KEY_LEN], 4, 101).unwrap();
        assert_eq!(
            same_hash_advanced.verify_continuity(&cp1, &vk),
            Err(CheckpointError::Fork { seq: 4 })
        );
        let shrunk_rows = AuditCheckpoint::sign(&key, 4, [0x22; KEY_LEN], 2, 101).unwrap();
        assert_eq!(
            shrunk_rows.verify_continuity(&cp1, &vk),
            Err(CheckpointError::Rollback {
                previous_seq: 3,
                current_seq: 4,
            })
        );
        let pruned_prev = AuditCheckpoint::sign(&key, 5, [0x11; KEY_LEN], 2, 100).unwrap();
        let impossible_growth = AuditCheckpoint::sign(&key, 6, [0x22; KEY_LEN], 5, 101).unwrap();
        assert_eq!(
            impossible_growth.verify_continuity(&pruned_prev, &vk),
            Err(CheckpointError::Fork { seq: 6 })
        );
        let same_seq_diff_count = AuditCheckpoint::sign(&key, 5, [0x11; KEY_LEN], 3, 101).unwrap();
        assert_eq!(
            same_seq_diff_count.verify_continuity(&pruned_prev, &vk),
            Err(CheckpointError::Fork { seq: 5 })
        );
    }
}
