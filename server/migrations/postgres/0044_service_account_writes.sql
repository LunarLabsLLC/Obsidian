CREATE TABLE service_account_writes (
    id BYTEA NOT NULL PRIMARY KEY CHECK (octet_length(id) = 16),
    token_id BYTEA NOT NULL REFERENCES service_account_grants (token_id),
    write_cbor BYTEA NOT NULL,
    seq BIGINT NOT NULL
);

CREATE INDEX service_account_writes_by_grant ON service_account_writes (token_id);
