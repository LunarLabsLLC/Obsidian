CREATE TABLE account_deletion_devices (
    account_id BYTEA NOT NULL CHECK (octet_length(account_id) = 16),
    device_id BYTEA NOT NULL CHECK (octet_length(device_id) = 16),
    signing_key BYTEA NOT NULL CHECK (octet_length(signing_key) = 32),
    PRIMARY KEY (account_id, device_id)
);
