CREATE TABLE vault_membership (
    vault_id BYTEA NOT NULL CHECK (octet_length(vault_id) = 16),
    seq BIGINT NOT NULL CHECK (seq >= 0),
    prev_hash BYTEA NOT NULL CHECK (octet_length(prev_hash) = 32),
    entry_hash BYTEA NOT NULL CHECK (octet_length(entry_hash) = 32),
    entry_cbor BYTEA NOT NULL,
    issuer_account BYTEA NOT NULL REFERENCES accounts (id) CHECK (octet_length(issuer_account) = 16),
    created_at BIGINT NOT NULL,
    PRIMARY KEY (vault_id, seq)
);
