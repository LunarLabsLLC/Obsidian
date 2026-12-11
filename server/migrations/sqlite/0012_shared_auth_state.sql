CREATE TABLE pending_auth (
    kind TEXT NOT NULL CHECK (kind IN ('registration', 'login', 'enrolment', 'credential-change')),
    id BLOB NOT NULL CHECK (length(id) = 16),
    payload BLOB NOT NULL CHECK (length(payload) > 0),
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (kind, id)
) STRICT;

CREATE INDEX pending_auth_by_expiry ON pending_auth (expires_at);

CREATE TABLE proof_replays (
    account_id BLOB NOT NULL CHECK (length(account_id) = 16),
    device_id BLOB NOT NULL CHECK (length(device_id) = 16),
    jti BLOB NOT NULL CHECK (length(jti) = 16),
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (account_id, device_id, jti)
) STRICT;

CREATE INDEX proof_replays_by_expiry ON proof_replays (expires_at);

CREATE TABLE rate_windows (
    scope TEXT NOT NULL,
    limit_key BLOB NOT NULL,
    expires_at INTEGER NOT NULL,
    hits INTEGER NOT NULL CHECK (hits >= 0),
    PRIMARY KEY (scope, limit_key)
) STRICT;

CREATE INDEX rate_windows_by_expiry ON rate_windows (expires_at);
