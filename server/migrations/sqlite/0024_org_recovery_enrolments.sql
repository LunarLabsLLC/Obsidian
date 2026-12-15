CREATE TABLE org_recovery_enrolments (
    enrolment_id BLOB NOT NULL PRIMARY KEY CHECK (length(enrolment_id) = 16),
    org_id BLOB NOT NULL REFERENCES organizations (id),
    member_account BLOB NOT NULL REFERENCES accounts (id) CHECK (length(member_account) = 16),
    enrolment_cbor BLOB NOT NULL,
    request_hash BLOB NOT NULL CHECK (length(request_hash) = 32),
    created_at INTEGER NOT NULL,
    revocation_cbor BLOB,
    revocation_hash BLOB CHECK (length(revocation_hash) = 32),
    revoked_at INTEGER,
    CHECK ((revoked_at IS NULL) = (revocation_cbor IS NULL) AND (revoked_at IS NULL) = (revocation_hash IS NULL))
) STRICT;

CREATE INDEX org_recovery_enrolments_by_member ON org_recovery_enrolments (org_id, member_account);
