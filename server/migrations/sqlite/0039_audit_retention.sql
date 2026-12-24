CREATE TABLE audit_checkpoints (
    seq INTEGER PRIMARY KEY CHECK (seq >= 1),
    checkpoint BLOB NOT NULL
) STRICT;

CREATE TRIGGER audit_checkpoints_no_update BEFORE UPDATE ON audit_checkpoints
BEGIN
    SELECT RAISE(ABORT, 'audit_checkpoints is append-only');
END;

CREATE TRIGGER audit_checkpoints_no_delete BEFORE DELETE ON audit_checkpoints
BEGIN
    SELECT RAISE(ABORT, 'audit_checkpoints is append-only');
END;

CREATE TABLE audit_removals (
    through_seq INTEGER PRIMARY KEY REFERENCES audit_checkpoints (seq),
    removed_at INTEGER NOT NULL
) STRICT;

CREATE TRIGGER audit_removals_no_update BEFORE UPDATE ON audit_removals
BEGIN
    SELECT RAISE(ABORT, 'audit_removals is append-only');
END;

CREATE TRIGGER audit_removals_no_delete BEFORE DELETE ON audit_removals
BEGIN
    SELECT RAISE(ABORT, 'audit_removals is append-only');
END;

DROP TRIGGER audit_log_no_delete;

CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
WHEN OLD.seq > COALESCE((SELECT MAX(through_seq) FROM audit_removals), 0)
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

DROP TRIGGER org_audit_entries_no_delete;

CREATE TRIGGER org_audit_entries_no_delete BEFORE DELETE ON org_audit_entries
WHEN OLD.seq > COALESCE((SELECT MAX(through_seq) FROM audit_removals), 0)
BEGIN
    SELECT RAISE(ABORT, 'org_audit_entries is append-only');
END;

CREATE TABLE retired_account_ids (
    account_id BLOB PRIMARY KEY CHECK (length(account_id) = 16)
) STRICT;
