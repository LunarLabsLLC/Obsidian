CREATE TABLE account_deletions (
    account_id BLOB PRIMARY KEY CHECK (length(account_id) = 16),
    requested_at INTEGER NOT NULL,
    due_at INTEGER NOT NULL CHECK (due_at >= requested_at),
    blocked_at INTEGER,
    deleted_at INTEGER
) STRICT;

CREATE INDEX account_deletions_by_due ON account_deletions (due_at);

CREATE TABLE account_deletion_files (
    owner_id BLOB NOT NULL CHECK (length(owner_id) = 16),
    attachment_id BLOB NOT NULL CHECK (length(attachment_id) = 16),
    size INTEGER NOT NULL CHECK (size >= 0),
    PRIMARY KEY (owner_id, attachment_id)
) STRICT;

CREATE TABLE vault_membership_unbound (
    vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
    seq INTEGER NOT NULL CHECK (seq >= 0),
    prev_hash BLOB NOT NULL CHECK (length(prev_hash) = 32),
    entry_hash BLOB NOT NULL CHECK (length(entry_hash) = 32),
    entry_cbor BLOB NOT NULL,
    issuer_account BLOB NOT NULL CHECK (length(issuer_account) = 16),
    created_at INTEGER NOT NULL,
    PRIMARY KEY (vault_id, seq)
) STRICT;

INSERT INTO vault_membership_unbound
    SELECT vault_id, seq, prev_hash, entry_hash, entry_cbor, issuer_account, created_at
    FROM vault_membership;

DROP TABLE vault_membership;

ALTER TABLE vault_membership_unbound RENAME TO vault_membership;
