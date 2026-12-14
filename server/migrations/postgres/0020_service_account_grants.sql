CREATE TABLE service_account_grants (
    token_id BYTEA NOT NULL PRIMARY KEY CHECK (octet_length(token_id) = 16),
    issuer_account BYTEA NOT NULL REFERENCES accounts (id) CHECK (octet_length(issuer_account) = 16),
    service_account BYTEA NOT NULL CHECK (octet_length(service_account) = 16),
    grant_cbor BYTEA NOT NULL,
    request_hash BYTEA NOT NULL CHECK (octet_length(request_hash) = 32),
    issued_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL CHECK (expires_at > issued_at),
    created_at BIGINT NOT NULL,
    revoked_at BIGINT
);

CREATE INDEX service_account_grants_by_issuer ON service_account_grants (issuer_account);
CREATE INDEX service_account_grants_by_service ON service_account_grants (service_account);
