CREATE TABLE org_groups (
    id BYTEA NOT NULL PRIMARY KEY CHECK (octet_length(id) = 16),
    org_id BYTEA NOT NULL REFERENCES organizations (id),
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
    created_at BIGINT NOT NULL,
    UNIQUE (org_id, id)
);

CREATE TABLE org_group_members (
    org_id BYTEA NOT NULL,
    group_id BYTEA NOT NULL,
    account_id BYTEA NOT NULL CHECK (octet_length(account_id) = 16),
    added_at BIGINT NOT NULL,
    PRIMARY KEY (org_id, group_id, account_id),
    FOREIGN KEY (org_id, group_id) REFERENCES org_groups (org_id, id) ON DELETE CASCADE
);

CREATE INDEX org_group_members_by_account ON org_group_members (org_id, account_id);
