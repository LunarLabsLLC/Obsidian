CREATE TABLE sync_accounts (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 16),
    owner_id BYTEA NOT NULL UNIQUE REFERENCES accounts (id),
    registry_seq BIGINT NOT NULL CHECK (registry_seq >= 0),
    registry_hash BYTEA NOT NULL CHECK (octet_length(registry_hash) = 32),
    used_bytes BIGINT NOT NULL CHECK (used_bytes >= 0),
    quota_bytes BIGINT NOT NULL CHECK (quota_bytes >= 0),
    created_at BIGINT NOT NULL
);

CREATE TABLE sync_registry_entries (
    account_id BYTEA NOT NULL REFERENCES sync_accounts (id),
    seq BIGINT NOT NULL CHECK (seq >= 0),
    entry BYTEA NOT NULL,
    PRIMARY KEY (account_id, seq)
);

CREATE TABLE sync_devices (
    account_id BYTEA NOT NULL REFERENCES sync_accounts (id),
    device_id BYTEA NOT NULL CHECK (octet_length(device_id) = 16),
    signing_key BYTEA NOT NULL CHECK (octet_length(signing_key) = 32),
    active BIGINT NOT NULL CHECK (active IN (0, 1)),
    PRIMARY KEY (account_id, device_id)
);

CREATE TABLE sync_vaults (
    account_id BYTEA NOT NULL REFERENCES sync_accounts (id),
    vault_id BYTEA NOT NULL CHECK (octet_length(vault_id) = 16),
    head_seq BIGINT NOT NULL CHECK (head_seq >= 0),
    head_hash BYTEA NOT NULL CHECK (octet_length(head_hash) = 32),
    created_at BIGINT NOT NULL,
    deleted_at BIGINT,
    PRIMARY KEY (account_id, vault_id)
);

CREATE TABLE sync_commits (
    account_id BYTEA NOT NULL,
    vault_id BYTEA NOT NULL,
    seq BIGINT NOT NULL CHECK (seq >= 0),
    hash BYTEA NOT NULL CHECK (octet_length(hash) = 32),
    body BYTEA NOT NULL,
    PRIMARY KEY (account_id, vault_id, seq),
    FOREIGN KEY (account_id, vault_id) REFERENCES sync_vaults (account_id, vault_id)
);

CREATE TABLE sync_records (
    account_id BYTEA NOT NULL,
    vault_id BYTEA NOT NULL,
    item_id BYTEA NOT NULL CHECK (octet_length(item_id) = 16),
    version BIGINT NOT NULL CHECK (version >= 1),
    changed_seq BIGINT NOT NULL CHECK (changed_seq >= 0),
    envelope BYTEA,
    wrapped_key BYTEA,
    envelope_hash BYTEA CHECK (envelope_hash IS NULL OR octet_length(envelope_hash) = 32),
    key_hash BYTEA CHECK (key_hash IS NULL OR octet_length(key_hash) = 32),
    size BIGINT NOT NULL CHECK (size >= 0),
    CHECK ((envelope IS NULL) = (wrapped_key IS NULL)),
    CHECK ((envelope IS NULL) = (envelope_hash IS NULL)),
    CHECK ((envelope IS NULL) = (key_hash IS NULL)),
    PRIMARY KEY (account_id, vault_id, item_id),
    FOREIGN KEY (account_id, vault_id) REFERENCES sync_vaults (account_id, vault_id)
);

CREATE INDEX sync_records_by_change ON sync_records (account_id, vault_id, changed_seq);

CREATE TABLE sync_mailboxes (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 16),
    account_id BYTEA NOT NULL REFERENCES sync_accounts (id),
    device_id BYTEA NOT NULL CHECK (octet_length(device_id) = 16),
    read_secret_hash BYTEA NOT NULL CHECK (octet_length(read_secret_hash) = 32),
    blob BYTEA,
    expires_at BIGINT NOT NULL,
    consumed_at BIGINT
);
