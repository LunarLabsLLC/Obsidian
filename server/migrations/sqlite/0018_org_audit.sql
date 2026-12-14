CREATE TABLE org_audit_entries (
    seq INTEGER NOT NULL PRIMARY KEY,
    org_id BLOB NOT NULL CHECK (length(org_id) = 16)
) STRICT;

CREATE INDEX org_audit_entries_by_org ON org_audit_entries (org_id, seq);

CREATE TRIGGER org_audit_entries_no_update BEFORE UPDATE ON org_audit_entries
BEGIN
    SELECT RAISE(ABORT, 'org_audit_entries is append-only');
END;

CREATE TRIGGER org_audit_entries_no_delete BEFORE DELETE ON org_audit_entries
BEGIN
    SELECT RAISE(ABORT, 'org_audit_entries is append-only');
END;
