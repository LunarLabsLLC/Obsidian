CREATE TABLE org_admin_permissions (
    org_id BYTEA NOT NULL REFERENCES organizations (id),
    account_id BYTEA NOT NULL CHECK (octet_length(account_id) = 16),
    permission TEXT NOT NULL,
    granted_at BIGINT NOT NULL,
    PRIMARY KEY (org_id, account_id, permission)
);

ALTER TABLE org_audit_entries
    ADD COLUMN subject_account_id BYTEA CHECK (octet_length(subject_account_id) = 16);
