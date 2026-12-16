CREATE TABLE vault_grants (
    vault_id BYTEA NOT NULL CHECK (octet_length(vault_id) = 16),
    recipient_account BYTEA NOT NULL CHECK (octet_length(recipient_account) = 16),
    sender_account BYTEA NOT NULL CHECK (octet_length(sender_account) = 16),
    epoch BIGINT NOT NULL CHECK (epoch >= 0),
    grant_cbor BYTEA NOT NULL,
    stored_at BIGINT NOT NULL,
    PRIMARY KEY (vault_id, recipient_account)
);
