ALTER TABLE operator_credentials DROP CONSTRAINT operator_credentials_scope_check;

ALTER TABLE operator_credentials ADD CONSTRAINT operator_credentials_scope_check
    CHECK (scope IN ('identity', 'identity:read', 'identity:write', 'plans:read', 'plans:write'));
