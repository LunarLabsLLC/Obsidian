CREATE TABLE hosted_links (
    account_id BLOB PRIMARY KEY REFERENCES accounts (id) CHECK (length(account_id) = 16),
    owner_ref BLOB NOT NULL UNIQUE CHECK (length(owner_ref) = 16),
    registration BLOB NOT NULL UNIQUE CHECK (length(registration) = 16),
    linked_at INTEGER NOT NULL
) STRICT;

CREATE TABLE hosted_tickets (
    ticket_hash BLOB PRIMARY KEY CHECK (length(ticket_hash) = 32),
    kind TEXT NOT NULL CHECK (kind IN ('create', 'sign-in', 'confirm')),
    owner_ref BLOB NOT NULL CHECK (length(owner_ref) = 16),
    account_id BLOB CHECK (account_id IS NULL OR length(account_id) = 16),
    expires_at INTEGER NOT NULL,
    CHECK ((kind = 'create') = (account_id IS NULL))
) STRICT;

CREATE INDEX hosted_tickets_by_expiry ON hosted_tickets (expires_at);
CREATE INDEX hosted_tickets_by_account ON hosted_tickets (account_id);

ALTER TABLE pending_auth
    ADD COLUMN account_id BLOB CHECK (account_id IS NULL OR length(account_id) = 16);

CREATE INDEX pending_auth_by_account ON pending_auth (account_id);
