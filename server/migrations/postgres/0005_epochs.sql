CREATE TABLE sync_epochs (
    account_id BYTEA NOT NULL PRIMARY KEY REFERENCES sync_accounts (id),
    epoch BIGINT NOT NULL CHECK (epoch >= 0),
    recovery BYTEA CHECK (recovery IS NULL OR octet_length(recovery) <= 4096)
);

CREATE TABLE sync_epoch_blobs (
    account_id BYTEA NOT NULL REFERENCES sync_epochs (account_id),
    device_id BYTEA NOT NULL CHECK (octet_length(device_id) = 16),
    blob BYTEA NOT NULL CHECK (octet_length(blob) BETWEEN 1 AND 4096),
    PRIMARY KEY (account_id, device_id)
);
