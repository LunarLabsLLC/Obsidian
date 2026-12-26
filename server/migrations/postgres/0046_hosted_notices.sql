ALTER TABLE operator_credentials DROP CONSTRAINT operator_credentials_scope_check;

ALTER TABLE operator_credentials ADD CONSTRAINT operator_credentials_scope_check
    CHECK (scope IN ('identity', 'identity:read', 'identity:write', 'notices:read', 'plans:read', 'plans:write'));

CREATE TABLE hosted_notices (
    seq BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY CHECK (seq >= 1),
    owner_ref BYTEA NOT NULL CHECK (octet_length(owner_ref) = 16),
    kind TEXT NOT NULL CHECK (kind IN ('recovery-started', 'recovery-cancelled', 'recovery-released', 'emergency-requested', 'emergency-released', 'deletion-scheduled', 'account-deleted')),
    at BIGINT NOT NULL
);

CREATE INDEX hosted_notices_by_time ON hosted_notices (at);
CREATE INDEX hosted_notices_by_owner ON hosted_notices (owner_ref);
