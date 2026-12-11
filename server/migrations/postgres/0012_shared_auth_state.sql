CREATE TABLE pending_auth (
    kind TEXT NOT NULL CHECK (kind IN ('registration', 'login', 'enrolment', 'credential-change')),
    id BYTEA NOT NULL CHECK (octet_length(id) = 16),
    payload BYTEA NOT NULL CHECK (octet_length(payload) > 0),
    expires_at BIGINT NOT NULL,
    PRIMARY KEY (kind, id)
);

CREATE INDEX pending_auth_by_expiry ON pending_auth (expires_at);

CREATE TABLE proof_replays (
    account_id BYTEA NOT NULL CHECK (octet_length(account_id) = 16),
    device_id BYTEA NOT NULL CHECK (octet_length(device_id) = 16),
    jti BYTEA NOT NULL CHECK (octet_length(jti) = 16),
    expires_at BIGINT NOT NULL,
    PRIMARY KEY (account_id, device_id, jti)
);

CREATE INDEX proof_replays_by_expiry ON proof_replays (expires_at);

CREATE TABLE rate_windows (
    scope TEXT NOT NULL,
    limit_key BYTEA NOT NULL,
    expires_at BIGINT NOT NULL,
    hits BIGINT NOT NULL CHECK (hits >= 0),
    PRIMARY KEY (scope, limit_key)
);

CREATE INDEX rate_windows_by_expiry ON rate_windows (expires_at);
