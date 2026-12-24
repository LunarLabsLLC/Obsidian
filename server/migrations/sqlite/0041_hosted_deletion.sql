CREATE TABLE operator_credentials (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    public_key BLOB NOT NULL UNIQUE CHECK (length(public_key) = 32),
    scope TEXT NOT NULL CHECK (scope IN ('identity', 'identity:read', 'identity:write')),
    created_at INTEGER NOT NULL,
    revoked_at INTEGER
) STRICT;

CREATE TABLE operator_requests (
    credential_id BLOB NOT NULL REFERENCES operator_credentials (id),
    request_id BLOB NOT NULL CHECK (length(request_id) = 16),
    body_hash BLOB NOT NULL CHECK (length(body_hash) = 32),
    status INTEGER NOT NULL CHECK (status BETWEEN 100 AND 599),
    response BLOB NOT NULL,
    at INTEGER NOT NULL,
    PRIMARY KEY (credential_id, request_id)
) STRICT;

CREATE INDEX operator_requests_by_time ON operator_requests (at);

CREATE TABLE hosted_deletions (
    seq INTEGER PRIMARY KEY CHECK (seq >= 1),
    owner_ref BLOB NOT NULL CHECK (length(owner_ref) = 16),
    deleted_at INTEGER NOT NULL
) STRICT;

CREATE INDEX hosted_deletions_by_time ON hosted_deletions (deleted_at);
