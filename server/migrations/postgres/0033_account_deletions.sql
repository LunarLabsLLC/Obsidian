CREATE TABLE account_deletions (
    account_id BYTEA PRIMARY KEY CHECK (octet_length(account_id) = 16),
    requested_at BIGINT NOT NULL,
    due_at BIGINT NOT NULL CHECK (due_at >= requested_at),
    deleted_at BIGINT
);

CREATE INDEX account_deletions_by_due ON account_deletions (due_at);

ALTER TABLE vault_membership DROP CONSTRAINT vault_membership_issuer_account_fkey;
