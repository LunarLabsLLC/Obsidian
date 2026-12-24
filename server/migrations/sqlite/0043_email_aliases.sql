CREATE TABLE email_aliases (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    account_id BLOB NOT NULL REFERENCES accounts (id) CHECK (length(account_id) = 16),
    address TEXT NOT NULL UNIQUE CHECK (length(address) BETWEEN 3 AND 254),
    created_at INTEGER NOT NULL
) STRICT;

CREATE INDEX email_aliases_by_account ON email_aliases (account_id, created_at, id);

CREATE TABLE email_alias_tombstones (
    address TEXT PRIMARY KEY CHECK (length(address) BETWEEN 3 AND 254),
    released_at INTEGER NOT NULL
) STRICT;

CREATE TABLE email_alias_over_limit (
    account_id BLOB PRIMARY KEY REFERENCES accounts (id) CHECK (length(account_id) = 16),
    since INTEGER NOT NULL
) STRICT;

CREATE TRIGGER email_aliases_not_tombstoned BEFORE INSERT ON email_aliases
WHEN EXISTS (SELECT 1 FROM email_alias_tombstones WHERE address = NEW.address)
BEGIN
    SELECT RAISE(ABORT, 'alias address is released');
END;
