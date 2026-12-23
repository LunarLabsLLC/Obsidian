CREATE TABLE hosted_links (
    account_id BYTEA PRIMARY KEY REFERENCES accounts (id) CHECK (octet_length(account_id) = 16),
    owner_ref BYTEA NOT NULL UNIQUE CHECK (octet_length(owner_ref) = 16),
    registration BYTEA NOT NULL UNIQUE CHECK (octet_length(registration) = 16),
    linked_at BIGINT NOT NULL
);

CREATE TABLE hosted_tickets (
    ticket_hash BYTEA PRIMARY KEY CHECK (octet_length(ticket_hash) = 32),
    kind TEXT NOT NULL CHECK (kind IN ('create', 'sign-in', 'confirm')),
    owner_ref BYTEA NOT NULL CHECK (octet_length(owner_ref) = 16),
    account_id BYTEA CHECK (account_id IS NULL OR octet_length(account_id) = 16),
    expires_at BIGINT NOT NULL,
    CHECK ((kind = 'create') = (account_id IS NULL))
);

CREATE INDEX hosted_tickets_by_expiry ON hosted_tickets (expires_at);
CREATE INDEX hosted_tickets_by_account ON hosted_tickets (account_id);

ALTER TABLE pending_auth
    ADD COLUMN account_id BYTEA CHECK (account_id IS NULL OR octet_length(account_id) = 16);

CREATE INDEX pending_auth_by_account ON pending_auth (account_id);
