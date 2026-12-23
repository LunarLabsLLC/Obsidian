CREATE TABLE account_deletion_devices (
    account_id BLOB NOT NULL CHECK (length(account_id) = 16),
    device_id BLOB NOT NULL CHECK (length(device_id) = 16),
    signing_key BLOB NOT NULL CHECK (length(signing_key) = 32),
    PRIMARY KEY (account_id, device_id)
) STRICT;
