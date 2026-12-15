ALTER TABLE organizations ADD COLUMN recovery_key BLOB;

ALTER TABLE org_recovery_enrolments ADD COLUMN superseded_at INTEGER;
