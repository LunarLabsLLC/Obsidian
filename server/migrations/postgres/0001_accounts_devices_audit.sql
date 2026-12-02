CREATE TABLE accounts (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 16),
    opaque_record BYTEA NOT NULL,
    stretching_profile TEXT NOT NULL CHECK (stretching_profile IN ('standard', 'constrained')),
    server_slot BYTEA NOT NULL,
    recovery_slot BYTEA NOT NULL,
    created_at BIGINT NOT NULL
);

CREATE TABLE devices (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 16),
    account_id BYTEA NOT NULL REFERENCES accounts (id),
    signing_key BYTEA NOT NULL UNIQUE CHECK (octet_length(signing_key) = 32),
    kind TEXT NOT NULL CHECK (kind IN ('native', 'browser')),
    status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
    created_at BIGINT NOT NULL,
    revoked_at BIGINT
);

CREATE INDEX devices_by_account ON devices (account_id);

CREATE TABLE audit_log (
    seq BIGINT PRIMARY KEY CHECK (seq >= 1),
    at BIGINT NOT NULL,
    event TEXT NOT NULL,
    account_id BYTEA CHECK (account_id IS NULL OR octet_length(account_id) = 16),
    device_id BYTEA CHECK (device_id IS NULL OR octet_length(device_id) = 16),
    prev_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(prev_hash) = 32),
    hash BYTEA NOT NULL UNIQUE CHECK (octet_length(hash) = 32)
);

CREATE FUNCTION audit_log_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only';
END;
$$;

CREATE TRIGGER audit_log_no_change BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_append_only();

CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_append_only();
