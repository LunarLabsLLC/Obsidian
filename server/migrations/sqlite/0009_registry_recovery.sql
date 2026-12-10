ALTER TABLE sync_accounts ADD COLUMN recovery_id BLOB
    CHECK (recovery_id IS NULL OR length(recovery_id) = 32);

ALTER TABLE sync_accounts ADD COLUMN recovery_key BLOB
    CHECK (recovery_key IS NULL OR length(recovery_key) = 32);

ALTER TABLE sync_accounts ADD COLUMN recovery_seq INTEGER NOT NULL DEFAULT -1
    CHECK (recovery_seq >= -1);

CREATE INDEX sync_accounts_by_recovery ON sync_accounts (recovery_id);
