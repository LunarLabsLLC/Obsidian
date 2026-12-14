CREATE TABLE emergency_grants (
    grant_id BYTEA NOT NULL PRIMARY KEY CHECK (octet_length(grant_id) = 16),
    owner_account BYTEA NOT NULL REFERENCES accounts (id) CHECK (octet_length(owner_account) = 16),
    contact_account BYTEA NOT NULL CHECK (octet_length(contact_account) = 16),
    waiting_period_secs BIGINT NOT NULL CHECK (waiting_period_secs >= 86400),
    grant_cbor BYTEA NOT NULL,
    request_hash BYTEA NOT NULL CHECK (octet_length(request_hash) = 32),
    created_at BIGINT NOT NULL,
    requested_at BIGINT,
    denied_at BIGINT,
    revoked_at BIGINT
);

CREATE INDEX emergency_grants_by_owner ON emergency_grants (owner_account);
CREATE INDEX emergency_grants_by_contact ON emergency_grants (contact_account);
