CREATE TABLE recovery_claims (
    id BYTEA NOT NULL PRIMARY KEY CHECK (octet_length(id) = 16),
    account_id BYTEA NOT NULL REFERENCES sync_accounts (id),
    recovery_id BYTEA NOT NULL CHECK (octet_length(recovery_id) = 32),
    started_at BIGINT NOT NULL,
    ready_at BIGINT NOT NULL CHECK (ready_at >= started_at),
    released_at BIGINT,
    state TEXT NOT NULL CHECK (state IN ('held', 'released', 'cancelled'))
);

CREATE INDEX recovery_claims_by_account ON recovery_claims (account_id, state);
