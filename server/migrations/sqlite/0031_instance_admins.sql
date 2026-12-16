CREATE TABLE instance_admins (
    account_id BLOB PRIMARY KEY REFERENCES accounts (id) CHECK (length(account_id) = 16),
    totp_secret BLOB NOT NULL,
    totp_last_step INTEGER NOT NULL,
    granted_at INTEGER NOT NULL
) STRICT;

CREATE TABLE instance_admin_recovery_codes (
    account_id BLOB NOT NULL REFERENCES instance_admins (account_id),
    code_hash BLOB NOT NULL CHECK (length(code_hash) = 32),
    PRIMARY KEY (account_id, code_hash)
) STRICT;

CREATE TABLE instance_admin_sessions (
    account_id BLOB NOT NULL REFERENCES instance_admins (account_id),
    device_id BLOB NOT NULL REFERENCES devices (id),
    started_at INTEGER NOT NULL,
    seen_at INTEGER NOT NULL,
    PRIMARY KEY (account_id, device_id)
) STRICT;
