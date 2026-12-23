CREATE TABLE account_deletion_operations (
    account_id BYTEA NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    device_id BYTEA NOT NULL CHECK (octet_length(device_id) = 16),
    id BYTEA NOT NULL CHECK (octet_length(id) = 16),
    action TEXT NOT NULL CHECK (action IN ('schedule', 'cancel')),
    outcome TEXT CHECK (outcome IN ('settled', 'expired', 'superseded', 'blocked')),
    due_at BIGINT,
    expires_at BIGINT NOT NULL,
    PRIMARY KEY (account_id, device_id, id)
);

CREATE INDEX account_deletion_operations_by_expiry ON account_deletion_operations (expires_at);
