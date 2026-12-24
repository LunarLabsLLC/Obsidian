CREATE TABLE operator_credentials (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 16),
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    public_key BYTEA NOT NULL UNIQUE CHECK (octet_length(public_key) = 32),
    scope TEXT NOT NULL CHECK (scope IN ('identity', 'identity:read', 'identity:write')),
    created_at BIGINT NOT NULL,
    revoked_at BIGINT
);

CREATE TABLE operator_requests (
    credential_id BYTEA NOT NULL REFERENCES operator_credentials (id),
    request_id BYTEA NOT NULL CHECK (octet_length(request_id) = 16),
    body_hash BYTEA NOT NULL CHECK (octet_length(body_hash) = 32),
    status BIGINT NOT NULL CHECK (status BETWEEN 100 AND 599),
    response BYTEA NOT NULL,
    at BIGINT NOT NULL,
    PRIMARY KEY (credential_id, request_id)
);

CREATE INDEX operator_requests_by_time ON operator_requests (at);

CREATE TABLE hosted_deletions (
    seq BIGINT PRIMARY KEY CHECK (seq >= 1),
    owner_ref BYTEA NOT NULL CHECK (octet_length(owner_ref) = 16),
    deleted_at BIGINT NOT NULL
);

CREATE INDEX hosted_deletions_by_time ON hosted_deletions (deleted_at);
