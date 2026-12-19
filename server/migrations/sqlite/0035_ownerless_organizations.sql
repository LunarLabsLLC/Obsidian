ALTER TABLE sync_accounts ALTER COLUMN owner_id DROP NOT NULL;

ALTER TABLE account_deletions DROP COLUMN blocked_at;
