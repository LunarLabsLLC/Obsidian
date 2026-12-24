CREATE TABLE plans (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    alias_limit INTEGER CHECK (alias_limit IS NULL OR alias_limit >= 0),
    attachment_bytes INTEGER CHECK (attachment_bytes IS NULL OR attachment_bytes >= 0),
    attachment_file_bytes INTEGER CHECK (attachment_file_bytes IS NULL OR attachment_file_bytes >= 0),
    team_hosting INTEGER NOT NULL CHECK (team_hosting IN (0, 1)),
    created_at INTEGER NOT NULL,
    retired_at INTEGER
) STRICT;

CREATE TABLE plan_grants (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    account_id BLOB REFERENCES accounts (id) CHECK (account_id IS NULL OR length(account_id) = 16),
    org_id BLOB REFERENCES organizations (id) CHECK (org_id IS NULL OR length(org_id) = 16),
    plan_id TEXT NOT NULL REFERENCES plans (id),
    credential_id BLOB REFERENCES operator_credentials (id) CHECK (credential_id IS NULL OR length(credential_id) = 16),
    reference BLOB CHECK (reference IS NULL OR length(reference) = 32),
    replaces BLOB REFERENCES plan_grants (id) CHECK (replaces IS NULL OR length(replaces) = 16),
    starts_at INTEGER NOT NULL,
    ends_at INTEGER,
    revoked_at INTEGER,
    created_at INTEGER NOT NULL,
    CHECK ((account_id IS NULL) <> (org_id IS NULL)),
    CHECK (ends_at IS NULL OR ends_at > starts_at),
    CHECK (credential_id IS NOT NULL OR reference IS NULL)
) STRICT;

CREATE INDEX plan_grants_by_account ON plan_grants (account_id);
CREATE INDEX plan_grants_by_org ON plan_grants (org_id);
CREATE INDEX plan_grants_by_credential ON plan_grants (credential_id);

CREATE TABLE instance_entitlements (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    default_plan_id TEXT NOT NULL REFERENCES plans (id)
) STRICT;

INSERT INTO plans (id, alias_limit, attachment_bytes, attachment_file_bytes, team_hosting, created_at)
VALUES ('instance', NULL, NULL, NULL, 1, 0);
INSERT INTO instance_entitlements (id, default_plan_id) VALUES (1, 'instance');

ALTER TABLE sync_accounts ADD COLUMN attachment_bytes INTEGER NOT NULL DEFAULT 0 CHECK (attachment_bytes >= 0);

UPDATE sync_accounts SET attachment_bytes = (
    SELECT COALESCE(SUM(size), 0) FROM attachments WHERE owner_id = sync_accounts.id
);

CREATE TRIGGER plan_grants_write_once BEFORE UPDATE ON plan_grants
WHEN OLD.revoked_at IS NOT NULL
  OR NEW.revoked_at IS NULL
  OR NEW.id IS NOT OLD.id
  OR NEW.account_id IS NOT OLD.account_id
  OR NEW.org_id IS NOT OLD.org_id
  OR NEW.plan_id IS NOT OLD.plan_id
  OR NEW.credential_id IS NOT OLD.credential_id
  OR NEW.reference IS NOT OLD.reference
  OR NEW.replaces IS NOT OLD.replaces
  OR NEW.starts_at IS NOT OLD.starts_at
  OR NEW.ends_at IS NOT OLD.ends_at
  OR NEW.created_at IS NOT OLD.created_at
BEGIN
    SELECT RAISE(ABORT, 'plan grants are write-once');
END;
