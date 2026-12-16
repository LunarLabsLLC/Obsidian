CREATE TABLE org_group_vaults (
    org_id BLOB NOT NULL,
    group_id BLOB NOT NULL,
    vault_id BLOB NOT NULL CHECK (length(vault_id) = 16),
    bound_at INTEGER NOT NULL,
    PRIMARY KEY (org_id, group_id, vault_id),
    FOREIGN KEY (org_id, group_id) REFERENCES org_groups (org_id, id) ON DELETE CASCADE
) STRICT;

CREATE INDEX org_group_vaults_by_vault ON org_group_vaults (org_id, vault_id);
