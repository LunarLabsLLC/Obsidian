CREATE TABLE account_deletion_operations (
    account_id BLOB NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    device_id BLOB NOT NULL CHECK (length(device_id) = 16),
    id BLOB NOT NULL CHECK (length(id) = 16),
    action TEXT NOT NULL CHECK (action IN ('schedule', 'cancel')),
    outcome TEXT CHECK (outcome IN ('settled', 'expired', 'superseded', 'blocked')),
    due_at INTEGER,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (account_id, device_id, id)
) STRICT;

CREATE INDEX account_deletion_operations_by_expiry ON account_deletion_operations (expires_at);
