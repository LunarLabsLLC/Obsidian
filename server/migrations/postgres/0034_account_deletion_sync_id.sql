ALTER TABLE account_deletions
    ADD COLUMN sync_account_id BYTEA CHECK (sync_account_id IS NULL OR octet_length(sync_account_id) = 16);

CREATE INDEX account_deletions_by_sync_account
    ON account_deletions (sync_account_id)
    WHERE sync_account_id IS NOT NULL;
