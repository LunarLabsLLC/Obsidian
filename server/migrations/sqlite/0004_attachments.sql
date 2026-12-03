CREATE TABLE attachments (
    id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    owner_id BLOB NOT NULL REFERENCES sync_accounts (id),
    created_at INTEGER NOT NULL
) STRICT;

CREATE INDEX attachments_by_owner ON attachments (owner_id);

CREATE TRIGGER attachments_write_once BEFORE UPDATE ON attachments
BEGIN
    SELECT RAISE(ABORT, 'attachments are write-once');
END;
