#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;

use std::collections::BTreeMap;

use obsidian_crypto::sha256;
use obsidian_keys::{ItemKey, ItemRecord, KeyError, VaultKey, WrappedItemKey};
#[cfg(not(target_arch = "wasm32"))]
use rusqlite::OpenFlags;
use rusqlite::config::DbConfig;
use rusqlite::{Connection, MAIN_DB, OptionalExtension, params};

use crate::commit::Leaf;
use crate::registry::Hash;
use crate::{ID_LEN, ItemId, RecordContext, VaultError, VaultId};

const SCHEMA_VERSION: i64 = 4;

const SLOTS_TABLE: &str = "
CREATE TABLE slots (
    name TEXT PRIMARY KEY,
    data BLOB NOT NULL
) STRICT;";

const RECORDS_TABLE: &str = "
CREATE TABLE records (
    vault_id BLOB NOT NULL,
    item_id BLOB NOT NULL,
    version INTEGER NOT NULL,
    wrapped_key BLOB NOT NULL,
    envelope BLOB NOT NULL,
    PRIMARY KEY (vault_id, item_id)
) STRICT;";

const ADDED_TABLES: &str = "
CREATE TABLE registry (
    seq INTEGER PRIMARY KEY,
    entry BLOB NOT NULL
) STRICT;
CREATE TABLE commits (
    vault_id BLOB NOT NULL,
    seq INTEGER NOT NULL,
    data BLOB NOT NULL,
    PRIMARY KEY (vault_id, seq)
) STRICT;
CREATE TABLE tombstones (
    vault_id BLOB NOT NULL,
    item_id BLOB NOT NULL,
    version INTEGER NOT NULL,
    PRIMARY KEY (vault_id, item_id)
) STRICT;
CREATE TABLE outbox (
    vault_id BLOB PRIMARY KEY,
    nonce BLOB NOT NULL,
    data BLOB NOT NULL
) STRICT;
CREATE TABLE sync_state (
    name TEXT PRIMARY KEY,
    value INTEGER NOT NULL
) STRICT;";

fn schema_sql() -> String {
    [SLOTS_TABLE, RECORDS_TABLE, ADDED_TABLES].concat()
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct NewFile<'a> {
    path: &'a Path,
    keep: bool,
}

#[cfg(not(target_arch = "wasm32"))]
impl NewFile<'_> {
    pub(crate) fn keep(mut self) {
        self.keep = true;
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for NewFile<'_> {
    fn drop(&mut self) {
        if !self.keep {
            remove(self.path);
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn create(path: &Path) -> Result<(Connection, NewFile<'_>), VaultError> {
    create_private_file(path)?;
    let file = NewFile { path, keep: false };
    check_permissions(path)?;
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    configure(&connection, JOURNAL_MODE)?;
    initialize(&connection)?;
    Ok((connection, file))
}

pub(crate) fn create_in_memory() -> Result<Connection, VaultError> {
    let connection = Connection::open_in_memory()?;
    configure(&connection, MEMORY_JOURNAL_MODE)?;
    initialize(&connection)?;
    Ok(connection)
}

fn initialize(connection: &Connection) -> Result<(), VaultError> {
    connection.execute_batch(&schema_sql())?;
    connection.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    Ok(())
}

pub(crate) fn open_bytes(bytes: &[u8]) -> Result<Connection, VaultError> {
    let mut connection = Connection::open_in_memory()?;
    connection.deserialize_read_exact(MAIN_DB, bytes, bytes.len(), false)?;
    configure(&connection, MEMORY_JOURNAL_MODE)?;
    verify(&connection)?;
    Ok(connection)
}

pub(crate) fn snapshot(connection: &mut Connection) -> Result<Vec<u8>, VaultError> {
    Ok(connection.serialize(MAIN_DB)?.to_vec())
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn remove(path: &Path) {
    for suffix in ["", "-journal", "-wal", "-shm"] {
        let mut file = path.as_os_str().to_owned();
        file.push(suffix);
        let _ = std::fs::remove_file(file);
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn create_private_file(path: &Path) -> Result<(), VaultError> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        create_private_dir(parent)?;
    }
    open_private_file(path)
        .map(drop)
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::AlreadyExists => VaultError::AlreadyExists,
            _ => VaultError::Storage,
        })
}

#[cfg(windows)]
fn create_private_dir(path: &Path) -> Result<(), VaultError> {
    obsidian_keystore::create_private_dir(path).map_err(|_| VaultError::Storage)
}

#[cfg(not(any(windows, target_arch = "wasm32")))]
fn create_private_dir(path: &Path) -> Result<(), VaultError> {
    let mut directory = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut directory, 0o700);
    directory
        .recursive(true)
        .create(path)
        .map_err(|_| VaultError::Storage)
}

#[cfg(windows)]
fn open_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    obsidian_keystore::create_private(path)
}

#[cfg(not(any(windows, target_arch = "wasm32")))]
fn open_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    let mut file = std::fs::OpenOptions::new();
    file.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut file, 0o600);
    file.open(path)
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn open(path: &Path) -> Result<Connection, VaultError> {
    check_permissions(path)?;
    #[cfg(windows)]
    {
        std::fs::metadata(path).map_err(|_| VaultError::Storage)?;
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            obsidian_keystore::restrict_private_dir(parent).map_err(|_| VaultError::Storage)?;
        }
    }
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    configure(&connection, JOURNAL_MODE)?;
    verify(&connection)?;
    Ok(connection)
}

fn verify(connection: &Connection) -> Result<(), VaultError> {
    let checks: Vec<String> = connection
        .prepare("SELECT * FROM pragma_integrity_check")?
        .query_map([], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    if checks != ["ok"] {
        return Err(VaultError::Tampered);
    }
    let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version != SCHEMA_VERSION {
        return Err(VaultError::UnsupportedVersion);
    }
    let expected = Connection::open_in_memory()?;
    expected.execute_batch(&schema_sql())?;
    if schema(connection)? != schema(&expected)? {
        return Err(VaultError::Tampered);
    }
    Ok(())
}

#[cfg(unix)]
fn check_permissions(path: &Path) -> Result<(), VaultError> {
    use std::os::unix::fs::PermissionsExt;
    let mode = |path: &Path| {
        std::fs::metadata(path)
            .map(|metadata| metadata.permissions().mode())
            .map_err(|_| VaultError::Storage)
    };
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if mode(path)? & 0o022 != 0 || mode(directory)? & 0o002 != 0 {
        return Err(VaultError::InsecurePermissions);
    }
    Ok(())
}

#[cfg(not(any(unix, target_arch = "wasm32")))]
fn check_permissions(_: &Path) -> Result<(), VaultError> {
    Ok(())
}

fn configure(connection: &Connection, journal: &str) -> Result<(), VaultError> {
    for (config, enabled) in [
        (DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false),
        (DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false),
        (DbConfig::SQLITE_DBCONFIG_ENABLE_FKEY, false),
    ] {
        if connection.set_db_config(config, enabled)? != enabled {
            return Err(VaultError::Storage);
        }
    }
    if journal_mode(connection)? != journal {
        return Err(VaultError::Tampered);
    }
    connection.pragma_update(None, "journal_mode", journal)?;
    if journal_mode(connection)? != journal {
        return Err(VaultError::Storage);
    }
    for (pragma, value) in [
        ("secure_delete", 1),
        ("trusted_schema", 0),
        ("recursive_triggers", 0),
        ("foreign_keys", 0),
        ("cell_size_check", 1),
        ("mmap_size", 0),
    ]
    .into_iter()
    .filter(|(pragma, _)| journal == JOURNAL_MODE || *pragma != "mmap_size")
    {
        connection.pragma_update(None, pragma, value)?;
        let actual: i64 = connection.pragma_query_value(None, pragma, |row| row.get(0))?;
        if actual != value {
            return Err(VaultError::Storage);
        }
    }
    Ok(())
}

const JOURNAL_MODE: &str = "delete";
const MEMORY_JOURNAL_MODE: &str = "memory";

fn journal_mode(connection: &Connection) -> Result<String, VaultError> {
    Ok(connection
        .pragma_query_value(None, "journal_mode", |row| row.get::<_, String>(0))?
        .to_lowercase())
}

fn one_row(changed: usize) -> Result<(), VaultError> {
    if changed == 1 {
        Ok(())
    } else {
        Err(VaultError::Tampered)
    }
}

type SchemaRow = (String, String, String, Option<String>);

fn schema(connection: &Connection) -> Result<Vec<SchemaRow>, VaultError> {
    let mut statement = connection
        .prepare("SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY type, name")?;
    let rows = statement
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })?
        .collect::<Result<_, _>>()?;
    Ok(rows)
}

pub(crate) fn slot(connection: &Connection, name: &str) -> Result<Option<Vec<u8>>, VaultError> {
    Ok(connection
        .query_row("SELECT data FROM slots WHERE name = ?1", [name], |row| {
            row.get(0)
        })
        .optional()?)
}

pub(crate) fn put_slot(connection: &Connection, name: &str, data: &[u8]) -> Result<(), VaultError> {
    one_row(connection.execute(
        "INSERT INTO slots (name, data) VALUES (?1, ?2) ON CONFLICT (name) DO UPDATE SET data = excluded.data",
        params![name, data],
    )?)
}

pub(crate) fn delete_slot(connection: &Connection, name: &str) -> Result<(), VaultError> {
    connection.execute("DELETE FROM slots WHERE name = ?1", [name])?;
    Ok(())
}

pub(crate) fn delete_vault(
    connection: &Connection,
    vault: VaultId,
    known_records: usize,
) -> Result<(), VaultError> {
    let stored: i64 = connection.query_row(
        "SELECT COUNT(*) FROM records WHERE vault_id = ?1",
        [vault.0],
        |row| row.get(0),
    )?;
    if usize::try_from(stored).ok() != Some(known_records) {
        return Err(VaultError::Stale);
    }
    for table in ["records", "tombstones", "commits"] {
        connection.execute(
            &format!("DELETE FROM {table} WHERE vault_id = ?1"),
            [vault.0],
        )?;
    }
    Ok(())
}

pub(crate) struct RecordRow {
    pub(crate) vault: VaultId,
    pub(crate) item: ItemId,
    pub(crate) version: u64,
    pub(crate) wrapped_key: WrappedItemKey,
    pub(crate) envelope: ItemRecord,
}

pub(crate) fn records(connection: &Connection) -> Result<Vec<RecordRow>, VaultError> {
    let mut statement = connection.prepare(
        "SELECT vault_id, item_id, version, wrapped_key, envelope FROM records ORDER BY vault_id, item_id",
    )?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, Vec<u8>>(3)?,
                row.get::<_, Vec<u8>>(4)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    rows.into_iter()
        .map(|(vault, item, version, wrapped_key, envelope)| {
            Ok(RecordRow {
                vault: VaultId(id(&vault)?),
                item: ItemId(id(&item)?),
                version: from_sql(version)?,
                wrapped_key: WrappedItemKey::from_cbor(&wrapped_key)?,
                envelope: ItemRecord::from_cbor(&envelope)?,
            })
        })
        .collect()
}

pub(crate) fn put_record(
    connection: &Connection,
    context: &RecordContext,
    vault_key: &VaultKey,
    item_key: &ItemKey,
    plaintext: &[u8],
) -> Result<(Hash, Hash), VaultError> {
    if vault_key.vault() != context.vault_id {
        return Err(VaultError::InvalidField);
    }
    let envelope = item_key.seal(
        context.vault_id,
        context.item_id,
        context.item_version,
        plaintext,
    )?;
    let wrapped_key = vault_key.wrap_item_key(context.item_id, item_key)?;
    let (wrapped_key, envelope) = (wrapped_key.to_cbor(), envelope.to_cbor());
    put_sealed_record(connection, context, &wrapped_key, &envelope)?;
    Ok((sha256(&envelope), sha256(&wrapped_key)))
}

pub(crate) fn put_sealed_record(
    connection: &Connection,
    context: &RecordContext,
    wrapped_key: &[u8],
    envelope: &[u8],
) -> Result<(), VaultError> {
    one_row(connection.execute(
        "INSERT INTO records (vault_id, item_id, version, wrapped_key, envelope) VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT (vault_id, item_id) DO UPDATE SET version = excluded.version,
         wrapped_key = excluded.wrapped_key, envelope = excluded.envelope",
        params![
            context.vault_id.0,
            context.item_id.0,
            to_sql(context.item_version)?,
            wrapped_key,
            envelope
        ],
    )?)?;
    connection.execute(
        "DELETE FROM tombstones WHERE vault_id = ?1 AND item_id = ?2",
        params![context.vault_id.0, context.item_id.0],
    )?;
    Ok(())
}

pub(crate) fn delete_record(
    connection: &Connection,
    vault: VaultId,
    item: ItemId,
    version: u64,
) -> Result<(), VaultError> {
    one_row(connection.execute(
        "DELETE FROM records WHERE vault_id = ?1 AND item_id = ?2",
        params![vault.0, item.0],
    )?)?;
    put_sync_tombstone(connection, vault, item, version)
}

pub(crate) fn tombstones(
    connection: &Connection,
) -> Result<Vec<(VaultId, ItemId, u64)>, VaultError> {
    let mut statement = connection
        .prepare("SELECT vault_id, item_id, version FROM tombstones ORDER BY vault_id, item_id")?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, i64>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    rows.into_iter()
        .map(|(vault, item, version)| {
            Ok((VaultId(id(&vault)?), ItemId(id(&item)?), from_sql(version)?))
        })
        .collect()
}

pub(crate) fn leaves(connection: &Connection, vault: VaultId) -> Result<Vec<Leaf>, VaultError> {
    let mut leaves = BTreeMap::new();
    let mut records = connection.prepare(
        "SELECT item_id, version, envelope, wrapped_key FROM records WHERE vault_id = ?1",
    )?;
    for row in records.query_map([vault.0], |row| {
        Ok((
            row.get::<_, Vec<u8>>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, Vec<u8>>(2)?,
            row.get::<_, Vec<u8>>(3)?,
        ))
    })? {
        let (item, version, envelope, wrapped_key) = row?;
        let item = ItemId(id(&item)?);
        let live = Some((sha256(&envelope), sha256(&wrapped_key)));
        leaves.insert(item, (from_sql(version)?, live));
    }
    let mut tombstones =
        connection.prepare("SELECT item_id, version FROM tombstones WHERE vault_id = ?1")?;
    for row in tombstones.query_map([vault.0], |row| {
        Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?))
    })? {
        let (item, version) = row?;
        if leaves
            .insert(ItemId(id(&item)?), (from_sql(version)?, None))
            .is_some()
        {
            return Err(VaultError::Tampered);
        }
    }
    Ok(leaves
        .into_iter()
        .map(|(item, (version, live))| Leaf {
            item,
            version,
            live,
        })
        .collect())
}

pub(crate) fn registry(connection: &Connection) -> Result<Vec<Vec<u8>>, VaultError> {
    sequence(
        connection,
        "SELECT seq, entry FROM registry ORDER BY seq",
        [],
    )
}

pub(crate) fn put_registry(
    connection: &Connection,
    seq: u64,
    entry: &[u8],
) -> Result<(), VaultError> {
    one_row(connection.execute(
        "INSERT INTO registry (seq, entry) VALUES (?1, ?2)",
        params![to_sql(seq)?, entry],
    )?)
}

pub(crate) fn commits(connection: &Connection, vault: VaultId) -> Result<Vec<Vec<u8>>, VaultError> {
    sequence(
        connection,
        "SELECT seq, data FROM commits WHERE vault_id = ?1 ORDER BY seq",
        [vault.0],
    )
}

pub(crate) fn commit_at(
    connection: &Connection,
    vault: VaultId,
    seq: u64,
) -> Result<Option<Vec<u8>>, VaultError> {
    Ok(connection
        .query_row(
            "SELECT data FROM commits WHERE vault_id = ?1 AND seq = ?2",
            params![vault.0, to_sql(seq)?],
            |row| row.get(0),
        )
        .optional()?)
}

pub(crate) fn put_commit(
    connection: &Connection,
    vault: VaultId,
    seq: u64,
    commit: &[u8],
) -> Result<(), VaultError> {
    one_row(connection.execute(
        "INSERT INTO commits (vault_id, seq, data) VALUES (?1, ?2, ?3)",
        params![vault.0, to_sql(seq)?, commit],
    )?)
}

pub(crate) fn put_outbox(
    connection: &Connection,
    vault: VaultId,
    nonce: &[u8],
    data: &[u8],
) -> Result<(), VaultError> {
    one_row(connection.execute(
        "INSERT INTO outbox (vault_id, nonce, data) VALUES (?1, ?2, ?3)
         ON CONFLICT(vault_id) DO UPDATE SET nonce = excluded.nonce, data = excluded.data",
        params![vault.0, nonce, data],
    )?)
}

pub(crate) struct OutboxRow {
    pub(crate) vault: VaultId,
    pub(crate) nonce: Vec<u8>,
    pub(crate) data: Vec<u8>,
}

pub(crate) fn outbox_rows(connection: &Connection) -> Result<Vec<OutboxRow>, VaultError> {
    let mut statement =
        connection.prepare("SELECT vault_id, nonce, data FROM outbox ORDER BY vault_id")?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    rows.into_iter()
        .map(|(vault, nonce, data)| {
            Ok(OutboxRow {
                vault: VaultId(id(&vault)?),
                nonce,
                data,
            })
        })
        .collect()
}

pub(crate) fn authenticated_time(connection: &Connection) -> Result<Option<u64>, VaultError> {
    let ms = connection
        .query_row(
            "SELECT value FROM sync_state WHERE name = 'authenticated-ms'",
            [],
            |row| row.get::<_, i64>(0),
        )
        .optional()?;
    ms.map(from_sql).transpose()
}

pub(crate) fn put_authenticated_time(connection: &Connection, ms: u64) -> Result<(), VaultError> {
    one_row(connection.execute(
        "INSERT INTO sync_state (name, value) VALUES ('authenticated-ms', ?1)
         ON CONFLICT(name) DO UPDATE SET value = excluded.value",
        [to_sql(ms)?],
    )?)
}

pub(crate) fn stored_vaults(connection: &Connection) -> Result<Vec<VaultId>, VaultError> {
    let mut statement = connection.prepare(
        "SELECT vault_id FROM commits UNION SELECT vault_id FROM records
         UNION SELECT vault_id FROM tombstones ORDER BY vault_id",
    )?;
    let rows = statement
        .query_map([], |row| row.get::<_, Vec<u8>>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    rows.iter().map(|vault| Ok(VaultId(id(vault)?))).collect()
}

fn sequence<P: rusqlite::Params>(
    connection: &Connection,
    sql: &str,
    params: P,
) -> Result<Vec<Vec<u8>>, VaultError> {
    let mut statement = connection.prepare(sql)?;
    let rows = statement
        .query_map(params, |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    rows.into_iter()
        .zip(0i64..)
        .map(|((seq, data), expected)| {
            if seq == expected {
                Ok(data)
            } else {
                Err(VaultError::Tampered)
            }
        })
        .collect()
}

pub(crate) fn open_record(
    row: &RecordRow,
    vault_key: &VaultKey,
    min_suite: u64,
) -> Result<(ItemKey, obsidian_crypto::Plaintext), VaultError> {
    if vault_key.vault() != row.vault {
        return Err(VaultError::Tampered);
    }
    open_record_with(row, min_suite, |wrapped, item| {
        vault_key.open_item_key(wrapped, item)
    })
}

pub(crate) fn open_record_with(
    row: &RecordRow,
    min_suite: u64,
    open_key: impl FnOnce(&WrappedItemKey, ItemId) -> Result<ItemKey, KeyError>,
) -> Result<(ItemKey, obsidian_crypto::Plaintext), VaultError> {
    if row.envelope.suite().id() < min_suite {
        return Err(VaultError::Downgrade);
    }
    let item_key = open_key(&row.wrapped_key, row.item)?;
    let plaintext = item_key.open(&row.envelope, row.vault, row.item, row.version)?;
    Ok((item_key, plaintext))
}

fn id(bytes: &[u8]) -> Result<[u8; ID_LEN], VaultError> {
    bytes.try_into().map_err(|_| VaultError::InvalidField)
}

fn to_sql(value: u64) -> Result<i64, VaultError> {
    i64::try_from(value).map_err(|_| VaultError::InvalidField)
}

fn from_sql(value: i64) -> Result<u64, VaultError> {
    u64::try_from(value).map_err(|_| VaultError::InvalidField)
}

pub(crate) fn replace_sync_rows(
    connection: &Connection,
    vault: VaultId,
    base: Option<u64>,
) -> Result<(), VaultError> {
    for table in ["records", "tombstones"] {
        connection.execute(
            &format!("DELETE FROM {table} WHERE vault_id = ?1"),
            [vault.0],
        )?;
    }
    connection.execute(
        "DELETE FROM commits WHERE vault_id = ?1 AND (?2 IS NULL OR seq > ?2)",
        params![vault.0, base.map(to_sql).transpose()?],
    )?;
    Ok(())
}

pub(crate) fn put_sync_tombstone(
    connection: &Connection,
    vault: VaultId,
    item: ItemId,
    version: u64,
) -> Result<(), VaultError> {
    one_row(connection.execute(
        "INSERT INTO tombstones (vault_id, item_id, version) VALUES (?1, ?2, ?3)",
        params![vault.0, item.0, to_sql(version)?],
    )?)
}

pub(crate) fn clear_outbox(connection: &Connection, vault: VaultId) -> Result<(), VaultError> {
    connection.execute("DELETE FROM outbox WHERE vault_id = ?1", [vault.0])?;
    Ok(())
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    #[test]
    fn every_connection_turns_secure_delete_on_and_checks_the_schema_version() {
        let directory = std::env::temp_dir().join(format!(
            "obsidian-db-{}",
            hex::encode(obsidian_crypto::random_bytes::<8>().unwrap())
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("vault.sqlite");
        let (created, file) = create(&path).unwrap();
        file.keep();
        for connection in [created, open(&path).unwrap()] {
            for (pragma, expected) in [
                ("secure_delete", 1),
                ("cell_size_check", 1),
                ("mmap_size", 0),
                ("trusted_schema", 0),
                ("recursive_triggers", 0),
                ("foreign_keys", 0),
            ] {
                let actual: i64 = connection
                    .pragma_query_value(None, pragma, |row| row.get(0))
                    .unwrap();
                assert_eq!(actual, expected, "{pragma}");
            }
            assert_eq!(journal_mode(&connection).unwrap(), JOURNAL_MODE);
        }
        assert_eq!(create(&path).err(), Some(VaultError::AlreadyExists));
        open(&path)
            .unwrap()
            .pragma_update(None, "user_version", 3)
            .unwrap();
        assert_eq!(open(&path).err(), Some(VaultError::UnsupportedVersion));
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
