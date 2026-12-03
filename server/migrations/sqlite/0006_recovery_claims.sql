CREATE TABLE recovery_claims (
    id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    account_id BLOB NOT NULL REFERENCES sync_accounts (id),
    recovery_id BLOB NOT NULL CHECK (length(recovery_id) = 32),
    started_at INTEGER NOT NULL,
    ready_at INTEGER NOT NULL CHECK (ready_at >= started_at),
    released_at INTEGER,
    state TEXT NOT NULL CHECK (state IN ('held', 'released', 'cancelled'))
) STRICT;

CREATE INDEX recovery_claims_by_account ON recovery_claims (account_id, state);
