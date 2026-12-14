ALTER TABLE audit_log
    ADD COLUMN hash_format BIGINT NOT NULL DEFAULT 1 CHECK (hash_format IN (1, 2));
