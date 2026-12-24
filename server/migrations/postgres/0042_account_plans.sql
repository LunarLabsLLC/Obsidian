CREATE TABLE plans (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64),
    alias_limit BIGINT CHECK (alias_limit IS NULL OR alias_limit >= 0),
    attachment_bytes BIGINT CHECK (attachment_bytes IS NULL OR attachment_bytes >= 0),
    attachment_file_bytes BIGINT CHECK (attachment_file_bytes IS NULL OR attachment_file_bytes >= 0),
    team_hosting BIGINT NOT NULL CHECK (team_hosting IN (0, 1)),
    created_at BIGINT NOT NULL,
    retired_at BIGINT
);

CREATE TABLE plan_grants (
    id BYTEA PRIMARY KEY CHECK (octet_length(id) = 16),
    account_id BYTEA REFERENCES accounts (id) CHECK (account_id IS NULL OR octet_length(account_id) = 16),
    org_id BYTEA REFERENCES organizations (id) CHECK (org_id IS NULL OR octet_length(org_id) = 16),
    plan_id TEXT NOT NULL REFERENCES plans (id),
    credential_id BYTEA REFERENCES operator_credentials (id) CHECK (credential_id IS NULL OR octet_length(credential_id) = 16),
    reference BYTEA CHECK (reference IS NULL OR octet_length(reference) = 32),
    replaces BYTEA REFERENCES plan_grants (id) CHECK (replaces IS NULL OR octet_length(replaces) = 16),
    starts_at BIGINT NOT NULL,
    ends_at BIGINT,
    revoked_at BIGINT,
    created_at BIGINT NOT NULL,
    CHECK ((account_id IS NULL) <> (org_id IS NULL)),
    CHECK (ends_at IS NULL OR ends_at > starts_at),
    CHECK (credential_id IS NOT NULL OR reference IS NULL)
);

CREATE INDEX plan_grants_by_account ON plan_grants (account_id);
CREATE INDEX plan_grants_by_org ON plan_grants (org_id);
CREATE INDEX plan_grants_by_credential ON plan_grants (credential_id);

CREATE TABLE instance_entitlements (
    id BIGINT PRIMARY KEY CHECK (id = 1),
    default_plan_id TEXT NOT NULL REFERENCES plans (id)
);

INSERT INTO plans (id, alias_limit, attachment_bytes, attachment_file_bytes, team_hosting, created_at)
VALUES ('instance', NULL, NULL, NULL, 1, 0);
INSERT INTO instance_entitlements (id, default_plan_id) VALUES (1, 'instance');

ALTER TABLE sync_accounts ADD COLUMN attachment_bytes BIGINT NOT NULL DEFAULT 0 CHECK (attachment_bytes >= 0);

UPDATE sync_accounts SET attachment_bytes = (
    SELECT COALESCE(SUM(size), 0) FROM attachments WHERE owner_id = sync_accounts.id
);

CREATE FUNCTION plan_grants_write_once() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF OLD.revoked_at IS NOT NULL
       OR NEW.revoked_at IS NULL
       OR NEW.id IS DISTINCT FROM OLD.id
       OR NEW.account_id IS DISTINCT FROM OLD.account_id
       OR NEW.org_id IS DISTINCT FROM OLD.org_id
       OR NEW.plan_id IS DISTINCT FROM OLD.plan_id
       OR NEW.credential_id IS DISTINCT FROM OLD.credential_id
       OR NEW.reference IS DISTINCT FROM OLD.reference
       OR NEW.replaces IS DISTINCT FROM OLD.replaces
       OR NEW.starts_at IS DISTINCT FROM OLD.starts_at
       OR NEW.ends_at IS DISTINCT FROM OLD.ends_at
       OR NEW.created_at IS DISTINCT FROM OLD.created_at
    THEN
        RAISE EXCEPTION 'plan grants are write-once';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER plan_grants_write_once BEFORE UPDATE ON plan_grants
    FOR EACH ROW EXECUTE FUNCTION plan_grants_write_once();
