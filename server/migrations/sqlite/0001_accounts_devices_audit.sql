CREATE TABLE accounts (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    opaque_record BLOB NOT NULL,
    stretching_profile TEXT NOT NULL CHECK (stretching_profile IN ('standard', 'constrained')),
    server_slot BLOB NOT NULL,
    recovery_slot BLOB NOT NULL,
    created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE devices (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    account_id BLOB NOT NULL REFERENCES accounts (id),
    signing_key BLOB NOT NULL UNIQUE CHECK (length(signing_key) = 32),
    kind TEXT NOT NULL CHECK (kind IN ('native', 'browser')),
    status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    created_at INTEGER NOT NULL,
    revoked_at INTEGER
) STRICT;

CREATE INDEX devices_by_account ON devices (account_id);

CREATE TABLE audit_log (
    seq INTEGER PRIMARY KEY CHECK (seq >= 1),
    at INTEGER NOT NULL,
    event TEXT NOT NULL,
    account_id BLOB CHECK (account_id IS NULL OR length(account_id) = 16),
    device_id BLOB CHECK (device_id IS NULL OR length(device_id) = 16),
    prev_hash BLOB NOT NULL UNIQUE CHECK (length(prev_hash) = 32),
    hash BLOB NOT NULL UNIQUE CHECK (length(hash) = 32)
) STRICT;

CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;
