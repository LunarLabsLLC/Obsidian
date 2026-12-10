ALTER TABLE sync_vaults ADD COLUMN head_counters BYTEA
    CHECK (head_counters IS NULL OR length(head_counters) % 24 = 0);
