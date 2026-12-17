CREATE TABLE account_deletions (
    account_id BYTEA PRIMARY KEY CHECK (octet_length(account_id) = 16),
    requested_at BIGINT NOT NULL,
    due_at BIGINT NOT NULL CHECK (due_at >= requested_at),
    blocked_at BIGINT,
    deleted_at BIGINT
);

CREATE INDEX account_deletions_by_due ON account_deletions (due_at);

CREATE TABLE account_deletion_files (
    owner_id BYTEA NOT NULL CHECK (octet_length(owner_id) = 16),
    attachment_id BYTEA NOT NULL CHECK (octet_length(attachment_id) = 16),
    size BIGINT NOT NULL CHECK (size >= 0),
    PRIMARY KEY (owner_id, attachment_id)
);

ALTER TABLE vault_membership DROP CONSTRAINT vault_membership_issuer_account_fkey;
