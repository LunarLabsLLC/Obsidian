CREATE TABLE vault_grants (
    vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
    recipient_account BLOB NOT NULL CHECK (length(recipient_account) = 16),
    sender_account BLOB NOT NULL CHECK (length(sender_account) = 16),
    epoch INTEGER NOT NULL CHECK (epoch >= 0),
    grant_cbor BLOB NOT NULL,
    stored_at INTEGER NOT NULL,
    PRIMARY KEY (vault_id, recipient_account)
) STRICT;
