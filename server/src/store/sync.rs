use obsidian_account::AccountId;
use obsidian_crypto::VerifyingKey;
use obsidian_sync::{SyncedDevicesResponse, WireRecord, WireRecordState};
use obsidian_vault::relay::{RelayDevice, RelayLeaf, RelayRegistry, commit_counters};
use obsidian_vault::{DeviceId, ItemId, VaultId};
use obsidian_vault::{MAX_REGISTRY_BYTES, MAX_REGISTRY_ENTRIES};
use sqlx::{Any, Executor};

use super::devices;

pub type SyncAccountId = [u8; 16];
pub type Hash = [u8; 32];

pub fn int(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

pub fn uint(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

pub(super) fn array<const N: usize>(bytes: &[u8]) -> Result<[u8; N], sqlx::Error> {
    <[u8; N]>::try_from(bytes)
        .map_err(|_| sqlx::Error::Decode("stored id has the wrong length".into()))
}

pub type Recovery = Option<(Hash, VerifyingKey)>;

pub struct NewSyncAccount {
    pub id: SyncAccountId,
    pub owner: AccountId,
    pub head: (u64, Hash),
    pub recovery: Recovery,
    pub quota: u64,
    pub created_at: i64,
}

#[derive(Debug)]
pub enum RegistryError {
    Full,
    Database(sqlx::Error),
}

impl From<sqlx::Error> for RegistryError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(error)
    }
}

fn recovery_columns(recovery: Recovery) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    match recovery {
        Some((id, key)) => (Some(id.to_vec()), Some(key.to_bytes().to_vec())),
        None => (None, None),
    }
}

pub async fn insert_account<'e>(
    db: impl Executor<'e, Database = Any>,
    account: &NewSyncAccount,
) -> Result<(), sqlx::Error> {
    let (recovery_id, recovery_key) = recovery_columns(account.recovery);
    sqlx::query(
        "INSERT INTO sync_accounts (id, owner_id, registry_seq, registry_hash, used_bytes, quota_bytes, created_at, \
         recovery_id, recovery_key, recovery_seq) VALUES ($1, $2, $3, $4, 0, $5, $6, $7, $8, $9)",
    )
    .bind(account.id.to_vec())
    .bind(account.owner.0.to_vec())
    .bind(int(account.head.0))
    .bind(account.head.1.to_vec())
    .bind(int(account.quota))
    .bind(account.created_at)
    .bind(recovery_id)
    .bind(recovery_key)
    .bind(int(account.head.0))
    .execute(db)
    .await
    .map(drop)
}

pub async fn recovery<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
) -> Result<Recovery, sqlx::Error> {
    type Row = (Option<Vec<u8>>, Option<Vec<u8>>);
    let row: Option<Row> =
        sqlx::query_as("SELECT recovery_id, recovery_key FROM sync_accounts WHERE id = $1")
            .bind(account.to_vec())
            .fetch_optional(db)
            .await?;
    let Some((Some(id), Some(key))) = row else {
        return Ok(None);
    };
    let key = VerifyingKey::from_bytes(&array(&key)?)
        .map_err(|_| sqlx::Error::Decode("stored recovery key is not a verifying key".into()))?;
    Ok(Some((array(&id)?, key)))
}

pub async fn set_recovery_confirmation<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
    proof: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE sync_accounts SET recovery_confirmation = $1 WHERE id = $2")
        .bind(proof)
        .bind(account.to_vec())
        .execute(db)
        .await
        .map(drop)
}

pub async fn recovery_confirmation<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
) -> Result<Option<String>, sqlx::Error> {
    sqlx::query_scalar("SELECT recovery_confirmation FROM sync_accounts WHERE id = $1")
        .bind(account.to_vec())
        .fetch_optional(db)
        .await
        .map(Option::flatten)
}

pub async fn accounts_without_cached_recovery<'e>(
    db: impl Executor<'e, Database = Any>,
) -> Result<Vec<SyncAccountId>, sqlx::Error> {
    let rows: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT id FROM sync_accounts WHERE recovery_seq <> registry_seq")
            .fetch_all(db)
            .await?;
    rows.iter().map(|id| array(id)).collect()
}

pub async fn registry_usage<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
) -> Result<(u64, u64), sqlx::Error> {
    let (entries, bytes): (i64, i64) = sqlx::query_as(
        "SELECT CAST(COUNT(*) AS BIGINT), CAST(COALESCE(SUM(length(entry)), 0) AS BIGINT) \
         FROM sync_registry_entries WHERE account_id = $1",
    )
    .bind(account.to_vec())
    .fetch_one(db)
    .await?;
    Ok((uint(entries), uint(bytes)))
}

pub async fn append_entries(
    db: &mut sqlx::AnyConnection,
    account: SyncAccountId,
    first_seq: u64,
    entries: &[Vec<u8>],
    removal: bool,
) -> Result<u64, RegistryError> {
    let added: u64 = entries.iter().map(|entry| entry.len() as u64).sum();
    let (stored_entries, stored_bytes) = registry_usage(&mut *db, account).await?;
    let count = stored_entries + entries.len() as u64;
    let bytes = stored_bytes + added;
    if !removal && (count > MAX_REGISTRY_ENTRIES as u64 || bytes > MAX_REGISTRY_BYTES) {
        return Err(RegistryError::Full);
    }
    for (seq, entry) in (first_seq..).zip(entries) {
        insert_entry(&mut *db, account, seq, entry).await?;
    }
    if 4 * count >= 3 * MAX_REGISTRY_ENTRIES as u64 || 4 * bytes >= 3 * MAX_REGISTRY_BYTES {
        tracing::warn!(
            entries = count,
            bytes,
            "a sync registry has passed 75% of its cap"
        );
    }
    Ok(added)
}

pub async fn account_of_owner<'e>(
    db: impl Executor<'e, Database = Any>,
    owner: AccountId,
) -> Result<Option<SyncAccountId>, sqlx::Error> {
    let row: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT id FROM sync_accounts WHERE owner_id = $1")
            .bind(owner.0.to_vec())
            .fetch_optional(db)
            .await?;
    row.map(|id| array(&id)).transpose()
}

pub async fn account_exists<'e>(
    db: impl Executor<'e, Database = Any>,
    id: SyncAccountId,
) -> Result<bool, sqlx::Error> {
    let row: Option<i64> = sqlx::query_scalar("SELECT 1 FROM sync_accounts WHERE id = $1")
        .bind(id.to_vec())
        .fetch_optional(db)
        .await?;
    Ok(row.is_some())
}

pub async fn registry_head<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
) -> Result<(u64, Hash), sqlx::Error> {
    let (seq, hash): (i64, Vec<u8>) =
        sqlx::query_as("SELECT registry_seq, registry_hash FROM sync_accounts WHERE id = $1")
            .bind(account.to_vec())
            .fetch_one(db)
            .await?;
    Ok((uint(seq), array(&hash)?))
}

pub async fn set_registry_state<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
    (seq, hash): (u64, Hash),
    recovery: Recovery,
) -> Result<(), sqlx::Error> {
    let (recovery_id, recovery_key) = recovery_columns(recovery);
    sqlx::query(
        "UPDATE sync_accounts SET registry_seq = $1, registry_hash = $2, recovery_id = $3, \
         recovery_key = $4, recovery_seq = $5 WHERE id = $6",
    )
    .bind(int(seq))
    .bind(hash.to_vec())
    .bind(recovery_id)
    .bind(recovery_key)
    .bind(int(seq))
    .bind(account.to_vec())
    .execute(db)
    .await
    .map(drop)
}

pub async fn registry_entries<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
    after: Option<u64>,
    limit: usize,
) -> Result<Vec<Vec<u8>>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT entry FROM sync_registry_entries WHERE account_id = $1 AND seq > $2 ORDER BY seq LIMIT $3",
    )
    .bind(account.to_vec())
    .bind(after.map_or(-1, int))
    .bind(i64::try_from(limit).unwrap_or(i64::MAX))
    .fetch_all(db)
    .await
}

pub async fn insert_entry<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
    seq: u64,
    entry: &[u8],
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO sync_registry_entries (account_id, seq, entry) VALUES ($1, $2, $3)")
        .bind(account.to_vec())
        .bind(int(seq))
        .bind(entry.to_vec())
        .execute(db)
        .await
        .map(drop)
}

async fn upsert_device<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
    device: &RelayDevice,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO sync_devices (account_id, device_id, signing_key, active, first_sync_tracked) VALUES ($1, $2, $3, $4, 1) \
         ON CONFLICT (account_id, device_id) DO UPDATE SET active = excluded.active",
    )
    .bind(account.to_vec())
    .bind(device.id.0.to_vec())
    .bind(device.key.to_bytes().to_vec())
    .bind(i64::from(device.active))
    .execute(db)
    .await
    .map(drop)
}

pub async fn store_devices(
    db: &mut sqlx::AnyConnection,
    account: SyncAccountId,
    registry: &RelayRegistry,
    now: i64,
) -> Result<(), sqlx::Error> {
    for device in registry.devices() {
        if !device.active
            && let Some((_, owner, _)) = device_key(&mut *db, account, device.id.0).await?
        {
            devices::revoke_with_sync_device(&mut *db, owner, device.id.0, now).await?;
        }
        upsert_device(&mut *db, account, &device).await?;
    }
    Ok(())
}

pub async fn active_devices<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
) -> Result<usize, sqlx::Error> {
    let devices: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sync_devices WHERE account_id = $1 AND active = 1",
    )
    .bind(account.to_vec())
    .fetch_one(db)
    .await?;
    Ok(uint(devices) as usize)
}

pub async fn device_key<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
    device: [u8; 16],
) -> Result<Option<(Vec<u8>, AccountId, usize)>, sqlx::Error> {
    let row: Option<(Vec<u8>, Vec<u8>, i64)> = sqlx::query_as(
        "SELECT d.signing_key, a.owner_id, \
         (SELECT COUNT(*) FROM sync_devices o WHERE o.account_id = d.account_id AND o.active = 1) \
         FROM sync_devices d JOIN sync_accounts a ON a.id = d.account_id \
         WHERE d.account_id = $1 AND d.device_id = $2 AND d.active = 1",
    )
    .bind(account.to_vec())
    .bind(device.to_vec())
    .fetch_optional(db)
    .await?;
    row.map(|(key, owner, devices)| Ok((key, AccountId(array(&owner)?), uint(devices) as usize)))
        .transpose()
}

pub async fn first_sync_due<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
    device: [u8; 16],
) -> Result<bool, sqlx::Error> {
    let due: Option<i64> = sqlx::query_scalar(
        "SELECT active FROM sync_devices \
         WHERE account_id = $1 AND device_id = $2 AND first_synced_at IS NULL",
    )
    .bind(account.to_vec())
    .bind(device.to_vec())
    .fetch_optional(db)
    .await?;
    Ok(due.is_some())
}

pub async fn record_first_sync<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
    device: [u8; 16],
    at: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE sync_devices SET first_synced_at = $1 \
         WHERE account_id = $2 AND device_id = $3 AND first_synced_at IS NULL",
    )
    .bind(at)
    .bind(account.to_vec())
    .bind(device.to_vec())
    .execute(db)
    .await
    .map(drop)
}

pub async fn synced_devices<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
) -> Result<SyncedDevicesResponse, sqlx::Error> {
    let rows: Vec<(Vec<u8>, Option<i64>)> = sqlx::query_as(
        "SELECT device_id, first_synced_at FROM sync_devices \
         WHERE account_id = $1 AND (first_synced_at IS NOT NULL OR first_sync_tracked = 1) \
         ORDER BY device_id",
    )
    .bind(account.to_vec())
    .fetch_all(db)
    .await?;
    let mut devices = SyncedDevicesResponse {
        synced: Vec::new(),
        unsynced: Vec::new(),
    };
    for (id, first_synced_at) in rows {
        let listed = match first_synced_at {
            Some(_) => &mut devices.synced,
            None => &mut devices.unsynced,
        };
        listed.push(DeviceId(array(&id)?));
    }
    Ok(devices)
}

pub struct StoredHead {
    pub vault: VaultId,
    pub seq: u64,
    pub hash: Hash,
    pub commit: Vec<u8>,
}

const COUNTER_ENTRY: usize = 24;

pub struct HeadCounters {
    pub vault: VaultId,
    pub seq: u64,
    pub hash: Hash,
    pub counters: Vec<u8>,
}

pub fn encode_counters(commit: &[u8]) -> Option<Vec<u8>> {
    let counters = commit_counters(commit).ok()?;
    let mut bytes = Vec::with_capacity(counters.len() * COUNTER_ENTRY);
    for (device, counter) in counters {
        bytes.extend_from_slice(&device.0);
        bytes.extend_from_slice(&counter.to_be_bytes());
    }
    Some(bytes)
}

pub fn counter_of(counters: &[u8], device: DeviceId) -> u64 {
    counters
        .as_chunks::<COUNTER_ENTRY>()
        .0
        .iter()
        .find(|entry| entry[..16] == device.0)
        .map(|entry| {
            let mut value = [0u8; 8];
            value.copy_from_slice(&entry[16..]);
            u64::from_be_bytes(value)
        })
        .unwrap_or(0)
}

pub async fn vault_head_commits<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
) -> Result<Vec<StoredHead>, sqlx::Error> {
    type Row = (Vec<u8>, i64, Vec<u8>, Vec<u8>);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT v.vault_id, v.head_seq, v.head_hash, c.body FROM sync_vaults v \
         JOIN sync_commits c ON c.account_id = v.account_id AND c.vault_id = v.vault_id AND c.seq = v.head_seq \
         WHERE v.account_id = $1 AND v.deleted_at IS NULL ORDER BY v.vault_id",
    )
    .bind(account.to_vec())
    .fetch_all(db)
    .await?;
    rows.into_iter()
        .map(|(vault, seq, hash, commit)| {
            Ok(StoredHead {
                vault: VaultId(array(&vault)?),
                seq: uint(seq),
                hash: array(&hash)?,
                commit,
            })
        })
        .collect()
}

pub async fn vault_heads(
    connection: &mut sqlx::AnyConnection,
    account: SyncAccountId,
) -> Result<Vec<HeadCounters>, sqlx::Error> {
    type Row = (Vec<u8>, i64, Vec<u8>, Option<Vec<u8>>);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT vault_id, head_seq, head_hash, head_counters FROM sync_vaults \
         WHERE account_id = $1 AND deleted_at IS NULL ORDER BY vault_id",
    )
    .bind(account.to_vec())
    .fetch_all(&mut *connection)
    .await?;
    let mut heads = Vec::with_capacity(rows.len());
    for (vault, seq, hash, counters) in rows {
        let vault = VaultId(array(&vault)?);
        let seq = uint(seq);
        let counters = match counters {
            Some(counters) => counters,
            None => head_counters_from_commit(&mut *connection, account, vault, seq).await?,
        };
        heads.push(HeadCounters {
            vault,
            seq,
            hash: array(&hash)?,
            counters,
        });
    }
    Ok(heads)
}

async fn head_counters_from_commit(
    connection: &mut sqlx::AnyConnection,
    account: SyncAccountId,
    vault: VaultId,
    seq: u64,
) -> Result<Vec<u8>, sqlx::Error> {
    let body: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT body FROM sync_commits WHERE account_id = $1 AND vault_id = $2 AND seq = $3",
    )
    .bind(account.to_vec())
    .bind(vault.0.to_vec())
    .bind(int(seq))
    .fetch_optional(connection)
    .await?;
    Ok(body
        .as_deref()
        .and_then(encode_counters)
        .unwrap_or_default())
}

pub enum VaultState {
    Missing,
    Deleted,
    Live(StoredHead),
}

pub async fn vault_head<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
    vault: VaultId,
) -> Result<VaultState, sqlx::Error> {
    type Row = (i64, Vec<u8>, Option<i64>, Option<Vec<u8>>);
    let row: Option<Row> = sqlx::query_as(
        "SELECT v.head_seq, v.head_hash, v.deleted_at, c.body FROM sync_vaults v \
         LEFT JOIN sync_commits c ON c.account_id = v.account_id AND c.vault_id = v.vault_id AND c.seq = v.head_seq \
         WHERE v.account_id = $1 AND v.vault_id = $2",
    )
    .bind(account.to_vec())
    .bind(vault.0.to_vec())
    .fetch_optional(db)
    .await?;
    Ok(match row {
        None => VaultState::Missing,
        Some((_, _, Some(_), _)) => VaultState::Deleted,
        Some((_, _, None, None)) => return Err(sqlx::Error::RowNotFound),
        Some((seq, hash, None, Some(commit))) => VaultState::Live(StoredHead {
            vault,
            seq: uint(seq),
            hash: array(&hash)?,
            commit,
        }),
    })
}

pub async fn mark_deleted<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
    vault: VaultId,
    at: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE sync_vaults SET deleted_at = $1 WHERE account_id = $2 AND vault_id = $3 AND deleted_at IS NULL",
    )
    .bind(at)
    .bind(account.to_vec())
    .bind(vault.0.to_vec())
    .execute(db)
    .await
    .map(drop)
}

pub async fn release_vault_data(
    db: &mut sqlx::AnyConnection,
    account: SyncAccountId,
    vault: VaultId,
) -> Result<u64, sqlx::Error> {
    let commit_bytes: i64 = sqlx::query_scalar(
        "SELECT CAST(COALESCE(SUM(length(body)), 0) AS BIGINT) FROM sync_commits \
         WHERE account_id = $1 AND vault_id = $2",
    )
    .bind(account.to_vec())
    .bind(vault.0.to_vec())
    .fetch_one(&mut *db)
    .await?;
    let record_bytes: i64 = sqlx::query_scalar(
        "SELECT CAST(COALESCE(SUM(size), 0) AS BIGINT) FROM sync_records \
         WHERE account_id = $1 AND vault_id = $2",
    )
    .bind(account.to_vec())
    .bind(vault.0.to_vec())
    .fetch_one(&mut *db)
    .await?;
    sqlx::query("DELETE FROM sync_records WHERE account_id = $1 AND vault_id = $2")
        .bind(account.to_vec())
        .bind(vault.0.to_vec())
        .execute(&mut *db)
        .await?;
    sqlx::query("DELETE FROM sync_commits WHERE account_id = $1 AND vault_id = $2")
        .bind(account.to_vec())
        .bind(vault.0.to_vec())
        .execute(&mut *db)
        .await?;
    Ok(uint(commit_bytes) + uint(record_bytes))
}

pub async fn vault_ids<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
) -> Result<Vec<VaultId>, sqlx::Error> {
    let rows: Vec<Vec<u8>> = sqlx::query_scalar(
        "SELECT vault_id FROM sync_vaults WHERE account_id = $1 AND deleted_at IS NULL",
    )
    .bind(account.to_vec())
    .fetch_all(db)
    .await?;
    rows.iter().map(|id| Ok(VaultId(array(id)?))).collect()
}

pub struct StoredLeaf {
    pub leaf: RelayLeaf,
    pub size: u64,
}

pub async fn leaves<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
    vault: VaultId,
) -> Result<Vec<StoredLeaf>, sqlx::Error> {
    type Row = (Vec<u8>, i64, Option<Vec<u8>>, Option<Vec<u8>>, i64);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT item_id, version, envelope_hash, key_hash, size FROM sync_records \
         WHERE account_id = $1 AND vault_id = $2",
    )
    .bind(account.to_vec())
    .bind(vault.0.to_vec())
    .fetch_all(db)
    .await?;
    rows.into_iter()
        .map(|(item, version, envelope, key, size)| {
            let live = match (envelope, key) {
                (Some(envelope), Some(key)) => Some((array(&envelope)?, array(&key)?)),
                _ => None,
            };
            Ok(StoredLeaf {
                leaf: RelayLeaf {
                    item: ItemId(array(&item)?),
                    version: uint(version),
                    live,
                },
                size: uint(size),
            })
        })
        .collect()
}

pub async fn charge<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
    delta: i64,
) -> Result<bool, sqlx::Error> {
    charge_over(db, account, delta, 0).await
}

pub async fn charge_over<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
    delta: i64,
    over_quota: usize,
) -> Result<bool, sqlx::Error> {
    let updated = sqlx::query(
        "UPDATE sync_accounts SET used_bytes = used_bytes + $1 \
         WHERE id = $2 AND used_bytes + $1 >= 0 \
         AND ($1 <= 0 OR used_bytes + $1 - $3 <= quota_bytes)",
    )
    .bind(delta)
    .bind(account.to_vec())
    .bind(int(over_quota as u64))
    .execute(db)
    .await?;
    Ok(updated.rows_affected() == 1)
}

pub async fn create_vault<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
    vault: VaultId,
    (seq, hash): (u64, Hash),
    counters: Option<Vec<u8>>,
    at: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO sync_vaults (account_id, vault_id, head_seq, head_hash, head_counters, created_at) VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(account.to_vec())
    .bind(vault.0.to_vec())
    .bind(int(seq))
    .bind(hash.to_vec())
    .bind(counters)
    .bind(at)
    .execute(db)
    .await
    .map(drop)
}

pub async fn move_head<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
    vault: VaultId,
    from: (u64, Hash),
    to: (u64, Hash),
    counters: Option<Vec<u8>>,
) -> Result<bool, sqlx::Error> {
    let updated = sqlx::query(
        "UPDATE sync_vaults SET head_seq = $1, head_hash = $2, head_counters = $3 \
         WHERE account_id = $4 AND vault_id = $5 AND head_seq = $6 AND head_hash = $7 AND deleted_at IS NULL",
    )
    .bind(int(to.0))
    .bind(to.1.to_vec())
    .bind(counters)
    .bind(account.to_vec())
    .bind(vault.0.to_vec())
    .bind(int(from.0))
    .bind(from.1.to_vec())
    .execute(db)
    .await?;
    Ok(updated.rows_affected() == 1)
}

pub async fn insert_commit<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
    vault: VaultId,
    (seq, hash): (u64, Hash),
    body: &[u8],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO sync_commits (account_id, vault_id, seq, hash, body) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(account.to_vec())
    .bind(vault.0.to_vec())
    .bind(int(seq))
    .bind(hash.to_vec())
    .bind(body.to_vec())
    .execute(db)
    .await
    .map(drop)
}

pub fn record_size(record: &WireRecord) -> u64 {
    match &record.state {
        WireRecordState::Live {
            envelope,
            wrapped_key,
        } => (envelope.len() + wrapped_key.len()) as u64,
        WireRecordState::Deleted => 0,
    }
}

pub async fn upsert_record<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
    vault: VaultId,
    record: &WireRecord,
    leaf: &RelayLeaf,
    changed_seq: u64,
) -> Result<(), sqlx::Error> {
    let (envelope, wrapped_key) = match &record.state {
        WireRecordState::Live {
            envelope,
            wrapped_key,
        } => (Some(envelope.clone()), Some(wrapped_key.clone())),
        WireRecordState::Deleted => (None, None),
    };
    sqlx::query(
        "INSERT INTO sync_records (account_id, vault_id, item_id, version, changed_seq, envelope, wrapped_key, envelope_hash, key_hash, size) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
         ON CONFLICT (account_id, vault_id, item_id) DO UPDATE SET version = excluded.version, \
         changed_seq = excluded.changed_seq, envelope = excluded.envelope, wrapped_key = excluded.wrapped_key, \
         envelope_hash = excluded.envelope_hash, key_hash = excluded.key_hash, size = excluded.size",
    )
    .bind(account.to_vec())
    .bind(vault.0.to_vec())
    .bind(record.item.0.to_vec())
    .bind(int(record.version))
    .bind(int(changed_seq))
    .bind(envelope)
    .bind(wrapped_key)
    .bind(leaf.live.map(|(envelope, _)| envelope.to_vec()))
    .bind(leaf.live.map(|(_, key)| key.to_vec()))
    .bind(int(record_size(record)))
    .execute(db)
    .await
    .map(drop)
}

pub async fn commits_size<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
    vault: VaultId,
    after: Option<u64>,
) -> Result<(u64, u64), sqlx::Error> {
    let (count, size): (i64, i64) = sqlx::query_as(
        "SELECT CAST(COUNT(*) AS BIGINT), CAST(COALESCE(SUM(length(body)), 0) AS BIGINT) FROM sync_commits \
         WHERE account_id = $1 AND vault_id = $2 AND seq > $3",
    )
    .bind(account.to_vec())
    .bind(vault.0.to_vec())
    .bind(after.map_or(-1, int))
    .fetch_one(db)
    .await?;
    Ok((uint(count), uint(size)))
}

pub async fn commits<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
    vault: VaultId,
    after: Option<u64>,
    limit: usize,
) -> Result<Vec<Vec<u8>>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT body FROM sync_commits WHERE account_id = $1 AND vault_id = $2 AND seq > $3 ORDER BY seq LIMIT $4",
    )
    .bind(account.to_vec())
    .bind(vault.0.to_vec())
    .bind(after.map_or(-1, int))
    .bind(i64::try_from(limit).unwrap_or(i64::MAX))
    .fetch_all(db)
    .await
}

pub async fn commit_page_within_budget(
    connection: &mut sqlx::AnyConnection,
    account: SyncAccountId,
    vault: VaultId,
    after: Option<u64>,
    limit: usize,
    budget: u64,
    commit_overhead: u64,
) -> Result<Vec<Vec<u8>>, sqlx::Error> {
    let sizes: Vec<(i64, i64)> = sqlx::query_as(
        "SELECT seq, CAST(length(body) AS BIGINT) FROM sync_commits \
         WHERE account_id = $1 AND vault_id = $2 AND seq > $3 ORDER BY seq LIMIT $4",
    )
    .bind(account.to_vec())
    .bind(vault.0.to_vec())
    .bind(after.map_or(-1, int))
    .bind(i64::try_from(limit).unwrap_or(i64::MAX))
    .fetch_all(&mut *connection)
    .await?;
    let mut used = 0u64;
    let mut last = None;
    for (seq, size) in &sizes {
        used = used.saturating_add(uint(*size).saturating_add(commit_overhead));
        if used > budget {
            break;
        }
        last = Some(*seq);
    }
    let Some(last) = last else {
        return Ok(Vec::new());
    };
    sqlx::query_scalar(
        "SELECT body FROM sync_commits \
         WHERE account_id = $1 AND vault_id = $2 AND seq > $3 AND seq <= $4 ORDER BY seq",
    )
    .bind(account.to_vec())
    .bind(vault.0.to_vec())
    .bind(after.map_or(-1, int))
    .bind(last)
    .fetch_all(&mut *connection)
    .await
}

pub async fn changed_records_size<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
    vault: VaultId,
    after: Option<u64>,
) -> Result<u64, sqlx::Error> {
    let size: i64 = sqlx::query_scalar(
        "SELECT CAST(COALESCE(SUM(size), 0) AS BIGINT) FROM sync_records \
         WHERE account_id = $1 AND vault_id = $2 AND changed_seq > $3",
    )
    .bind(account.to_vec())
    .bind(vault.0.to_vec())
    .bind(after.map_or(-1, int))
    .fetch_one(db)
    .await?;
    Ok(uint(size))
}

type RecordRow = (Vec<u8>, i64, Option<Vec<u8>>, Option<Vec<u8>>);

fn wire_record(
    (item, version, envelope, wrapped_key): RecordRow,
) -> Result<WireRecord, sqlx::Error> {
    Ok(WireRecord {
        item: ItemId(array(&item)?),
        version: uint(version),
        state: match (envelope, wrapped_key) {
            (Some(envelope), Some(wrapped_key)) => WireRecordState::Live {
                envelope,
                wrapped_key,
            },
            _ => WireRecordState::Deleted,
        },
    })
}

pub async fn changed_records<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
    vault: VaultId,
    after: Option<u64>,
) -> Result<Vec<WireRecord>, sqlx::Error> {
    let rows: Vec<RecordRow> = sqlx::query_as(
        "SELECT item_id, version, envelope, wrapped_key FROM sync_records \
         WHERE account_id = $1 AND vault_id = $2 AND changed_seq > $3 ORDER BY item_id",
    )
    .bind(account.to_vec())
    .bind(vault.0.to_vec())
    .bind(after.map_or(-1, int))
    .fetch_all(db)
    .await?;
    rows.into_iter().map(wire_record).collect()
}

pub async fn record_page<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
    vault: VaultId,
    after: Option<ItemId>,
    limit: usize,
) -> Result<Vec<(WireRecord, u64)>, sqlx::Error> {
    type Row = (Vec<u8>, i64, Option<Vec<u8>>, Option<Vec<u8>>, i64);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT item_id, version, envelope, wrapped_key, size FROM sync_records \
         WHERE account_id = $1 AND vault_id = $2 AND item_id > $3 ORDER BY item_id LIMIT $4",
    )
    .bind(account.to_vec())
    .bind(vault.0.to_vec())
    .bind(after.map_or_else(Vec::new, |item| item.0.to_vec()))
    .bind(i64::try_from(limit).unwrap_or(i64::MAX))
    .fetch_all(db)
    .await?;
    rows.into_iter()
        .map(|(item, version, envelope, wrapped_key, size)| {
            Ok((
                wire_record((item, version, envelope, wrapped_key))?,
                uint(size),
            ))
        })
        .collect()
}

pub struct RecordPage {
    pub records: Vec<(WireRecord, u64)>,
    pub has_more: bool,
}

pub async fn record_page_within_budget(
    connection: &mut sqlx::AnyConnection,
    account: SyncAccountId,
    vault: VaultId,
    after: Option<ItemId>,
    limit: usize,
    budget: u64,
    record_overhead: u64,
) -> Result<RecordPage, sqlx::Error> {
    let sizes: Vec<(Vec<u8>, i64)> = sqlx::query_as(
        "SELECT item_id, size FROM sync_records \
         WHERE account_id = $1 AND vault_id = $2 AND item_id > $3 ORDER BY item_id LIMIT $4",
    )
    .bind(account.to_vec())
    .bind(vault.0.to_vec())
    .bind(after.map_or_else(Vec::new, |item| item.0.to_vec()))
    .bind(i64::try_from(limit).unwrap_or(i64::MAX))
    .fetch_all(&mut *connection)
    .await?;
    let mut used = 0u64;
    let mut fitting = 0usize;
    for (_, size) in &sizes {
        used = used.saturating_add(uint(*size).saturating_add(record_overhead));
        if used > budget {
            break;
        }
        fitting += 1;
    }
    let records = match fitting.checked_sub(1).map(|last| &sizes[last].0) {
        None => Vec::new(),
        Some(last_item) => {
            type Row = (Vec<u8>, i64, Option<Vec<u8>>, Option<Vec<u8>>, i64);
            let rows: Vec<Row> = sqlx::query_as(
                "SELECT item_id, version, envelope, wrapped_key, size FROM sync_records \
                     WHERE account_id = $1 AND vault_id = $2 AND item_id > $3 AND item_id <= $4 \
                     ORDER BY item_id",
            )
            .bind(account.to_vec())
            .bind(vault.0.to_vec())
            .bind(after.map_or_else(Vec::new, |item| item.0.to_vec()))
            .bind(last_item.clone())
            .fetch_all(&mut *connection)
            .await?;
            rows.into_iter()
                .map(|(item, version, envelope, wrapped_key, size)| {
                    Ok((
                        wire_record((item, version, envelope, wrapped_key))?,
                        uint(size),
                    ))
                })
                .collect::<Result<Vec<_>, sqlx::Error>>()?
        }
    };
    Ok(RecordPage {
        has_more: fitting < sizes.len(),
        records,
    })
}

pub struct NewMailbox {
    pub id: [u8; 16],
    pub account: SyncAccountId,
    pub device: [u8; 16],
    pub read_secret_hash: Hash,
    pub blob: Vec<u8>,
    pub expires_at: u64,
    pub kind: &'static str,
}

pub async fn insert_mailbox<'e>(
    db: impl Executor<'e, Database = Any>,
    mailbox: &NewMailbox,
) -> Result<bool, sqlx::Error> {
    let inserted = sqlx::query(
        "INSERT INTO sync_mailboxes (id, account_id, device_id, read_secret_hash, blob, expires_at, kind) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (id) DO NOTHING",
    )
    .bind(mailbox.id.to_vec())
    .bind(mailbox.account.to_vec())
    .bind(mailbox.device.to_vec())
    .bind(mailbox.read_secret_hash.to_vec())
    .bind(mailbox.blob.clone())
    .bind(int(mailbox.expires_at))
    .bind(mailbox.kind)
    .execute(db)
    .await?;
    Ok(inserted.rows_affected() == 1)
}

pub struct StoredMailbox {
    pub account: Vec<u8>,
    pub device: Vec<u8>,
    pub read_secret_hash: Vec<u8>,
    pub blob: Option<Vec<u8>>,
    pub expires_at: u64,
    pub kind: String,
}

pub async fn mailbox<'e>(
    db: impl Executor<'e, Database = Any>,
    id: [u8; 16],
) -> Result<Option<StoredMailbox>, sqlx::Error> {
    type Row = (Vec<u8>, Vec<u8>, Vec<u8>, Option<Vec<u8>>, i64, String);
    let row: Option<Row> = sqlx::query_as(
        "SELECT account_id, device_id, read_secret_hash, blob, expires_at, kind FROM sync_mailboxes WHERE id = $1",
    )
    .bind(id.to_vec())
    .fetch_optional(db)
    .await?;
    Ok(row.map(
        |(account, device, read_secret_hash, blob, expires_at, kind)| StoredMailbox {
            account,
            device,
            read_secret_hash,
            blob,
            expires_at: uint(expires_at),
            kind,
        },
    ))
}

pub async fn read_pairing_sender<'e>(
    db: impl Executor<'e, Database = Any>,
    account: SyncAccountId,
    paired: [u8; 16],
    at: u64,
) -> Result<Option<Vec<u8>>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT m.device_id FROM sync_mailboxes m \
         JOIN sync_devices d ON d.account_id = m.account_id AND d.device_id = m.id \
         WHERE m.id = $1 AND m.kind = 'pairing' AND m.account_id = $2 \
           AND m.consumed_at IS NOT NULL AND m.expires_at > $3 AND d.first_synced_at IS NULL",
    )
    .bind(paired.to_vec())
    .bind(account.to_vec())
    .bind(int(at))
    .fetch_optional(db)
    .await
}

pub async fn post_pairing_reveal<'e>(
    db: impl Executor<'e, Database = Any>,
    id: [u8; 16],
    nonce: Hash,
    at: u64,
) -> Result<bool, sqlx::Error> {
    let updated = sqlx::query(
        "UPDATE sync_mailboxes SET reveal_nonce = $1, reveal_posted = 1 \
         WHERE id = $2 AND kind = 'pairing-challenge' AND reveal_posted = 0 AND expires_at > $3",
    )
    .bind(nonce.to_vec())
    .bind(id.to_vec())
    .bind(int(at))
    .execute(db)
    .await?;
    Ok(updated.rows_affected() == 1)
}

pub async fn pairing_reveal<'e>(
    db: impl Executor<'e, Database = Any>,
    id: [u8; 16],
    account: SyncAccountId,
    device: [u8; 16],
    at: u64,
) -> Result<Option<Vec<u8>>, sqlx::Error> {
    let row: Option<(Vec<u8>,)> = sqlx::query_as(
        "SELECT reveal_nonce FROM sync_mailboxes \
         WHERE id = $1 AND kind = 'pairing-challenge' AND account_id = $2 AND device_id = $3 \
           AND reveal_nonce IS NOT NULL AND expires_at > $4",
    )
    .bind(id.to_vec())
    .bind(account.to_vec())
    .bind(device.to_vec())
    .bind(int(at))
    .fetch_optional(db)
    .await?;
    Ok(row.map(|(nonce,)| nonce))
}

pub async fn consume_mailbox<'e>(
    db: impl Executor<'e, Database = Any>,
    id: [u8; 16],
    at: u64,
) -> Result<bool, sqlx::Error> {
    let updated = sqlx::query(
        "UPDATE sync_mailboxes SET blob = NULL, consumed_at = $1 WHERE id = $2 AND blob IS NOT NULL",
    )
    .bind(int(at))
    .bind(id.to_vec())
    .execute(db)
    .await?;
    Ok(updated.rows_affected() == 1)
}

pub async fn delete_expired_mailboxes<'e>(
    db: impl Executor<'e, Database = Any>,
    now: u64,
) -> Result<u64, sqlx::Error> {
    let deleted = sqlx::query("DELETE FROM sync_mailboxes WHERE expires_at <= $1")
        .bind(int(now))
        .execute(db)
        .await?;
    Ok(deleted.rows_affected())
}
