CREATE TABLE emergency_grants (
    grant_id BLOB NOT NULL PRIMARY KEY CHECK (length(grant_id) = 16),
    owner_account BLOB NOT NULL REFERENCES accounts (id) CHECK (length(owner_account) = 16),
    contact_account BLOB NOT NULL CHECK (length(contact_account) = 16),
    waiting_period_secs INTEGER NOT NULL CHECK (waiting_period_secs >= 86400),
    grant_cbor BLOB NOT NULL,
    request_hash BLOB NOT NULL CHECK (length(request_hash) = 32),
    created_at INTEGER NOT NULL,
    requested_at INTEGER,
    denied_at INTEGER,
    revoked_at INTEGER
) STRICT;

CREATE INDEX emergency_grants_by_owner ON emergency_grants (owner_account);
CREATE INDEX emergency_grants_by_contact ON emergency_grants (contact_account);
