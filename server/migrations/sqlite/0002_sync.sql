CREATE TABLE sync_accounts (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    owner_id BLOB NOT NULL UNIQUE REFERENCES accounts (id),
    registry_seq INTEGER NOT NULL CHECK (registry_seq >= 0),
    registry_hash BLOB NOT NULL CHECK (length(registry_hash) = 32),
    used_bytes INTEGER NOT NULL CHECK (used_bytes >= 0),
    quota_bytes INTEGER NOT NULL CHECK (quota_bytes >= 0),
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE sync_registry_entries (
    account_id BLOB NOT NULL REFERENCES sync_accounts (id),
    seq INTEGER NOT NULL CHECK (seq >= 0),
    entry BLOB NOT NULL,
    PRIMARY KEY (account_id, seq)
) STRICT;

CREATE TABLE sync_devices (
    account_id BLOB NOT NULL REFERENCES sync_accounts (id),
    device_id BLOB NOT NULL CHECK (length(device_id) = 16),
    signing_key BLOB NOT NULL CHECK (length(signing_key) = 32),
    active INTEGER NOT NULL CHECK (active IN (0, 1)),
    PRIMARY KEY (account_id, device_id)
) STRICT;

CREATE TABLE sync_vaults (
    account_id BLOB NOT NULL REFERENCES sync_accounts (id),
    vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
    head_seq INTEGER NOT NULL CHECK (head_seq >= 0),
    head_hash BLOB NOT NULL CHECK (length(head_hash) = 32),
    created_at INTEGER NOT NULL,
    deleted_at INTEGER,
    PRIMARY KEY (account_id, vault_id)
) STRICT;

CREATE TABLE sync_commits (
    account_id BLOB NOT NULL,
    vault_id BLOB NOT NULL,
    seq INTEGER NOT NULL CHECK (seq >= 0),
    hash BLOB NOT NULL CHECK (length(hash) = 32),
    body BLOB NOT NULL,
    PRIMARY KEY (account_id, vault_id, seq),
    FOREIGN KEY (account_id, vault_id) REFERENCES sync_vaults (account_id, vault_id)
) STRICT;

CREATE TABLE sync_records (
    account_id BLOB NOT NULL,
    vault_id BLOB NOT NULL,
    item_id BLOB NOT NULL CHECK (length(item_id) = 16),
    version INTEGER NOT NULL CHECK (version >= 1),
    changed_seq INTEGER NOT NULL CHECK (changed_seq >= 0),
    envelope BLOB,
    wrapped_key BLOB,
    envelope_hash BLOB CHECK (envelope_hash IS NULL OR length(envelope_hash) = 32),
    key_hash BLOB CHECK (key_hash IS NULL OR length(key_hash) = 32),
    size INTEGER NOT NULL CHECK (size >= 0),
    CHECK ((envelope IS NULL) = (wrapped_key IS NULL)),
    CHECK ((envelope IS NULL) = (envelope_hash IS NULL)),
    CHECK ((envelope IS NULL) = (key_hash IS NULL)),
    PRIMARY KEY (account_id, vault_id, item_id),
    FOREIGN KEY (account_id, vault_id) REFERENCES sync_vaults (account_id, vault_id)
) STRICT;

CREATE INDEX sync_records_by_change ON sync_records (account_id, vault_id, changed_seq);

CREATE TABLE sync_mailboxes (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    account_id BLOB NOT NULL REFERENCES sync_accounts (id),
    device_id BLOB NOT NULL CHECK (length(device_id) = 16),
    read_secret_hash BLOB NOT NULL CHECK (length(read_secret_hash) = 32),
    blob BLOB,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER
) STRICT;
