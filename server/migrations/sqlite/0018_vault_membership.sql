CREATE TABLE vault_membership (
    vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
    seq INTEGER NOT NULL CHECK (seq >= 0),
    prev_hash BLOB NOT NULL CHECK (length(prev_hash) = 32),
    entry_hash BLOB NOT NULL CHECK (length(entry_hash) = 32),
    entry_cbor BLOB NOT NULL,
    issuer_account BLOB NOT NULL REFERENCES accounts (id) CHECK (length(issuer_account) = 16),
    created_at INTEGER NOT NULL,
    PRIMARY KEY (vault_id, seq)
) STRICT;
