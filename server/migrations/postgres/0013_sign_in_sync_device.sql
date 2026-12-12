ALTER TABLE devices ADD COLUMN sync_device BYTEA
    CHECK (sync_device IS NULL OR length(sync_device) = 16);
