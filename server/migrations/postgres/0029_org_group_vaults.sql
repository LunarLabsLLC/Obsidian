CREATE TABLE org_group_vaults (
    org_id BYTEA NOT NULL,
    group_id BYTEA NOT NULL,
    vault_id BYTEA NOT NULL CHECK (octet_length(vault_id) = 16),
    bound_at BIGINT NOT NULL,
    PRIMARY KEY (org_id, group_id, vault_id),
    FOREIGN KEY (org_id, group_id) REFERENCES org_groups (org_id, id) ON DELETE CASCADE
);

CREATE INDEX org_group_vaults_by_vault ON org_group_vaults (org_id, vault_id);
