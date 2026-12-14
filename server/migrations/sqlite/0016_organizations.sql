CREATE TABLE organizations (
    id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    owner_account_id BLOB NOT NULL REFERENCES sync_accounts (id),
    request_hash BLOB NOT NULL CHECK (length(request_hash) = 32),
    roster BLOB NOT NULL,
    policy BLOB NOT NULL,
    policy_seq INTEGER NOT NULL CHECK (policy_seq > 0),
    created_at INTEGER NOT NULL
) STRICT;

CREATE INDEX organizations_by_owner ON organizations (owner_account_id);
