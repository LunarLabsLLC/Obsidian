CREATE TABLE account_blocks (
    account_id BYTEA PRIMARY KEY REFERENCES accounts (id) CHECK (octet_length(account_id) = 16),
    reason TEXT NOT NULL CHECK (octet_length(reason) >= 1 AND octet_length(reason) <= 32),
    blocked_at BIGINT NOT NULL
);
