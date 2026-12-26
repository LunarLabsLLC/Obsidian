PRAGMA defer_foreign_keys = ON;

CREATE TABLE operator_credentials_kept AS SELECT * FROM operator_credentials;

DROP TABLE operator_credentials;

CREATE TABLE operator_credentials (
    id BLOB PRIMARY KEY CHECK (length(id) = 16),
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    public_key BLOB NOT NULL UNIQUE CHECK (length(public_key) = 32),
    scope TEXT NOT NULL CHECK (scope IN ('identity', 'identity:read', 'identity:write', 'notices:read', 'plans:read', 'plans:write')),
    created_at INTEGER NOT NULL,
    revoked_at INTEGER
) STRICT;

INSERT INTO operator_credentials (id, name, public_key, scope, created_at, revoked_at)
    SELECT id, name, public_key, scope, created_at, revoked_at FROM operator_credentials_kept;

DROP TABLE operator_credentials_kept;

CREATE TABLE hosted_notices (
    seq INTEGER PRIMARY KEY AUTOINCREMENT CHECK (seq >= 1),
    owner_ref BLOB NOT NULL CHECK (length(owner_ref) = 16),
    kind TEXT NOT NULL CHECK (kind IN ('recovery-started', 'recovery-cancelled', 'recovery-released', 'emergency-requested', 'emergency-released', 'deletion-scheduled', 'account-deleted')),
    at INTEGER NOT NULL
) STRICT;

CREATE INDEX hosted_notices_by_time ON hosted_notices (at);
CREATE INDEX hosted_notices_by_owner ON hosted_notices (owner_ref);
