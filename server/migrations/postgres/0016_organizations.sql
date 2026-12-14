CREATE TABLE organizations (
    id BYTEA NOT NULL PRIMARY KEY CHECK (octet_length(id) = 16),
    owner_account_id BYTEA NOT NULL REFERENCES sync_accounts (id),
    request_hash BYTEA NOT NULL CHECK (octet_length(request_hash) = 32),
    roster BYTEA NOT NULL,
    policy BYTEA NOT NULL,
    policy_seq BIGINT NOT NULL CHECK (policy_seq > 0),
    created_at BIGINT NOT NULL
);

CREATE INDEX organizations_by_owner ON organizations (owner_account_id);
