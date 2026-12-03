CREATE TABLE sync_epochs (
    account_id BLOB NOT NULL PRIMARY KEY REFERENCES sync_accounts (id),
    epoch INTEGER NOT NULL CHECK (epoch >= 0),
    recovery BLOB CHECK (recovery IS NULL OR length(recovery) <= 4096)
) STRICT;

CREATE TABLE sync_epoch_blobs (
    account_id BLOB NOT NULL REFERENCES sync_epochs (account_id),
    device_id BLOB NOT NULL CHECK (length(device_id) = 16),
    blob BLOB NOT NULL CHECK (length(blob) BETWEEN 1 AND 4096),
    PRIMARY KEY (account_id, device_id)
) STRICT;
