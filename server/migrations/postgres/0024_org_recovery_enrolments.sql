CREATE TABLE org_recovery_enrolments (
    enrolment_id BYTEA NOT NULL PRIMARY KEY CHECK (octet_length(enrolment_id) = 16),
    org_id BYTEA NOT NULL REFERENCES organizations (id),
    member_account BYTEA NOT NULL REFERENCES accounts (id) CHECK (octet_length(member_account) = 16),
    enrolment_cbor BYTEA NOT NULL,
    request_hash BYTEA NOT NULL CHECK (octet_length(request_hash) = 32),
    created_at BIGINT NOT NULL,
    revocation_cbor BYTEA,
    revocation_hash BYTEA CHECK (octet_length(revocation_hash) = 32),
    revoked_at BIGINT,
    CHECK ((revoked_at IS NULL) = (revocation_cbor IS NULL) AND (revoked_at IS NULL) = (revocation_hash IS NULL))
);

CREATE INDEX org_recovery_enrolments_by_member ON org_recovery_enrolments (org_id, member_account);
