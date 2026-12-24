CREATE TABLE audit_checkpoints (
    seq BIGINT PRIMARY KEY CHECK (seq >= 1),
    checkpoint BYTEA NOT NULL
);

CREATE TABLE audit_removals (
    through_seq BIGINT PRIMARY KEY REFERENCES audit_checkpoints (seq),
    removed_at BIGINT NOT NULL
);

CREATE FUNCTION audit_retention_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% is append-only', TG_TABLE_NAME;
END;
$$;

CREATE TRIGGER audit_checkpoints_no_change BEFORE UPDATE OR DELETE ON audit_checkpoints
    FOR EACH ROW EXECUTE FUNCTION audit_retention_append_only();

CREATE TRIGGER audit_checkpoints_no_truncate BEFORE TRUNCATE ON audit_checkpoints
    FOR EACH STATEMENT EXECUTE FUNCTION audit_retention_append_only();

CREATE TRIGGER audit_removals_no_change BEFORE UPDATE OR DELETE ON audit_removals
    FOR EACH ROW EXECUTE FUNCTION audit_retention_append_only();

CREATE TRIGGER audit_removals_no_truncate BEFORE TRUNCATE ON audit_removals
    FOR EACH STATEMENT EXECUTE FUNCTION audit_retention_append_only();

CREATE OR REPLACE FUNCTION audit_log_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.seq <= (SELECT MAX(through_seq) FROM audit_removals) THEN
            RETURN OLD;
        END IF;
    END IF;
    RAISE EXCEPTION 'audit_log is append-only';
END;
$$;

CREATE OR REPLACE FUNCTION org_audit_entries_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.seq <= (SELECT MAX(through_seq) FROM audit_removals) THEN
            RETURN OLD;
        END IF;
    END IF;
    RAISE EXCEPTION 'org_audit_entries is append-only';
END;
$$;

CREATE TABLE retired_account_ids (
    account_id BYTEA PRIMARY KEY CHECK (octet_length(account_id) = 16)
);
