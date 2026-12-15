ALTER TABLE organizations ADD COLUMN recovery_key BYTEA;

ALTER TABLE org_recovery_enrolments ADD COLUMN superseded_at BIGINT;
