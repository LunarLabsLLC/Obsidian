CREATE TABLE org_groups (
    id BLOB NOT NULL PRIMARY KEY CHECK (length(id) = 16),
    org_id BLOB NOT NULL REFERENCES organizations (id),
    name TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 128),
    created_at INTEGER NOT NULL,
    UNIQUE (org_id, id)
) STRICT;

CREATE TABLE org_group_members (
    org_id BLOB NOT NULL,
    group_id BLOB NOT NULL,
    account_id BLOB NOT NULL CHECK (length(account_id) = 16),
    added_at INTEGER NOT NULL,
    PRIMARY KEY (org_id, group_id, account_id),
    FOREIGN KEY (org_id, group_id) REFERENCES org_groups (org_id, id) ON DELETE CASCADE
) STRICT;

CREATE INDEX org_group_members_by_account ON org_group_members (org_id, account_id);
