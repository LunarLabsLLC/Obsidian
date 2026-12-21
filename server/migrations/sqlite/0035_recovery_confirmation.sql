ALTER TABLE sync_accounts ADD COLUMN recovery_confirmation TEXT
    CHECK (recovery_confirmation IS NULL OR length(recovery_confirmation) <= 4096);
