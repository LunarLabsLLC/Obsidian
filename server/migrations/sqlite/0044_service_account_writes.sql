CREATE TABLE service_account_writes (
    id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    token_id BLOB NOT NULL REFERENCES service_account_grants (token_id),
    write_cbor BLOB NOT NULL,
    seq INTEGER NOT NULL
) STRICT;

CREATE INDEX service_account_writes_by_grant ON service_account_writes (token_id);
