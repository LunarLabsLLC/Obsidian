CREATE TABLE service_account_grants (
    token_id BLOB NOT NULL PRIMARY KEY CHECK (length(token_id) = 16),
    issuer_account BLOB NOT NULL REFERENCES accounts (id) CHECK (length(issuer_account) = 16),
    service_account BLOB NOT NULL CHECK (length(service_account) = 16),
    grant_cbor BLOB NOT NULL,
    request_hash BLOB NOT NULL CHECK (length(request_hash) = 32),
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL CHECK (expires_at > issued_at),
    created_at INTEGER NOT NULL,
    revoked_at INTEGER
) STRICT;

CREATE INDEX service_account_grants_by_issuer ON service_account_grants (issuer_account);
CREATE INDEX service_account_grants_by_service ON service_account_grants (service_account);
