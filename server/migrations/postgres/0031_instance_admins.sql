CREATE TABLE instance_admins (
    account_id BYTEA PRIMARY KEY REFERENCES accounts (id) CHECK (octet_length(account_id) = 16),
    totp_secret BYTEA NOT NULL,
    totp_last_step BIGINT NOT NULL,
    granted_at BIGINT NOT NULL
);

CREATE TABLE instance_admin_recovery_codes (
    account_id BYTEA NOT NULL REFERENCES instance_admins (account_id),
    code_hash BYTEA NOT NULL CHECK (octet_length(code_hash) = 32),
    PRIMARY KEY (account_id, code_hash)
);

CREATE TABLE instance_admin_sessions (
    account_id BYTEA NOT NULL REFERENCES instance_admins (account_id),
    device_id BYTEA NOT NULL REFERENCES devices (id),
    started_at BIGINT NOT NULL,
    seen_at BIGINT NOT NULL,
    PRIMARY KEY (account_id, device_id)
);
