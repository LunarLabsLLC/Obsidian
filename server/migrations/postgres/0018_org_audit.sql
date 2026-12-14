CREATE TABLE org_audit_entries (
    seq BIGINT NOT NULL PRIMARY KEY,
    org_id BYTEA NOT NULL CHECK (octet_length(org_id) = 16)
);

CREATE INDEX org_audit_entries_by_org ON org_audit_entries (org_id, seq);

CREATE FUNCTION org_audit_entries_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'org_audit_entries is append-only';
END;
$$;

CREATE TRIGGER org_audit_entries_no_change BEFORE UPDATE OR DELETE ON org_audit_entries
    FOR EACH ROW EXECUTE FUNCTION org_audit_entries_append_only();

CREATE TRIGGER org_audit_entries_no_truncate BEFORE TRUNCATE ON org_audit_entries
    FOR EACH STATEMENT EXECUTE FUNCTION org_audit_entries_append_only();
