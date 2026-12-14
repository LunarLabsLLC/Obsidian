CREATE TABLE org_admin_permissions (
    org_id BLOB NOT NULL REFERENCES organizations (id),
    account_id BLOB NOT NULL CHECK (length(account_id) = 16),
    permission TEXT NOT NULL,
    granted_at INTEGER NOT NULL,
    PRIMARY KEY (org_id, account_id, permission)
) STRICT;

ALTER TABLE org_audit_entries
    ADD COLUMN subject_account_id BLOB CHECK (length(subject_account_id) = 16);
